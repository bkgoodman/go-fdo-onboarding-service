// SPDX-FileCopyrightText: (C) 2026 Dell Technologies
// SPDX-License-Identifier: Apache 2.0
// Author: Brad Goodman

package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"iter"
	"log"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"errors"
	"github.com/fido-device-onboard/go-fdo"
	"github.com/fido-device-onboard/go-fdo/cbor"
	"github.com/fido-device-onboard/go-fdo/cose"
	"github.com/fido-device-onboard/go-fdo/custom"
	"github.com/fido-device-onboard/go-fdo/fsim"
	transport "github.com/fido-device-onboard/go-fdo/http"
	"github.com/fido-device-onboard/go-fdo/protocol"
	"github.com/fido-device-onboard/go-fdo/serviceinfo"
	"github.com/fido-device-onboard/go-fdo/sqlite"
	"github.com/fido-device-onboard/go-fdo/tpm/tpmquote"
)

func init() {
	// Set up logging BEFORE any go-fdo code runs to prevent library from setting its own logger
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})))

	// Register pull command flags
	pullURL = flag.String("pull-url", "", "Pull vouchers from a remote Holder (PullAuth) and exit")
	pullDID = flag.String("pull-did", "", "Resolve Holder URL from DID URI (used with --pull-url or standalone)")
	pullKeyFile = flag.String("pull-key", "", "Owner private key PEM file for pull authentication")
	pullDelegateKey = flag.String("pull-delegate-key", "", "Delegate private key PEM file for delegate-based pull")
	pullDelegateChain = flag.String("pull-delegate-chain", "", "Delegate certificate chain PEM file")
	pullOwnerPub = flag.String("pull-owner-pub", "", "Owner public key PEM file (for delegate mode without owner private key)")
	pullHolderKey = flag.String("pull-holder-key", "", "Holder public key PEM file for signature verification")
	pullOutputDir = flag.String("pull-output", "", "Output directory for downloaded vouchers (default: config voucher dir)")
	pullListOnly = flag.Bool("pull-list", false, "List vouchers only, do not download")
	pullJSONOutput = flag.Bool("pull-json", false, "Output pull results as JSON")

	// Register delegate command flags
	createDelegate = flag.String("create-delegate", "", "Create delegate cert signed by owner key (name required) and exit")
	signDelegateCSR = flag.String("sign-delegate-csr", "", "Sign an external CSR with owner key (CSR PEM path) and exit")
	generateDelegateCSR = flag.String("generate-delegate-csr", "", "Generate delegate key + CSR for parent signing (name required) and exit")
	importDelegateChain = flag.String("import-delegate-chain", "", "Import signed cert chain for existing delegate key (name required) and exit")
	listDelegates = flag.Bool("list-delegates", false, "List all delegate keys and exit")
	delegatePermissions = flag.String("delegate-permissions", "voucher-claim", "Comma-separated delegate permissions (voucher-claim,redirect,etc)")
	delegateSubject = flag.String("delegate-subject", "", "Subject CN for delegate certificate (default: delegate name)")
	delegateKeyType = flag.String("delegate-key-type", "ec384", "Key type for delegate: ec256, ec384, rsa2048, rsa3072")
	delegateValidity = flag.Int("delegate-validity", 365, "Delegate certificate validity in days")
	delegateOutput = flag.String("delegate-output", "", "Output directory for delegate PEM files (default: stdout)")
	delegateChainFile = flag.String("delegate-chain", "", "Delegate certificate chain PEM file (for --import-delegate-chain)")
}

// Global configuration
var config *Config

// Command line flags
var (
	configPath       = flag.String("config", "fdoserver.cfg", "Path to configuration file")
	initOnly         = flag.Bool("init-only", false, "Initialize database and keys only, then exit")
	debug            = flag.Bool("debug", false, "Enable debug logging")
	generateOwnerKey = flag.Bool("generate-owner-key", false, "Generate new owner keys and exit")
	printOwnerKey    = flag.Bool("print-owner-key", false, "Print owner public keys in PEM format and exit")
	importOwnerKey   = flag.String("import-owner-key", "", "Import owner private key from PEM file (replaces the existing key of the same type) and exit")

	// Voucher receiver token management flags
	listReceiverTokens   = flag.Bool("list-receiver-tokens", false, "List all voucher receiver tokens and exit")
	addReceiverToken     = flag.String("add-receiver-token", "", "Add voucher receiver token: '<token> <description> <expires_hours>' and exit")
	deleteReceiverToken  = flag.String("delete-receiver-token", "", "Delete voucher receiver token and exit")
	cleanupExpiredTokens = flag.Bool("cleanup-expired-tokens", false, "Remove expired voucher receiver tokens and exit")

	// Trusted manufacturer/supplier keys for the voucher receiver
	listTrustedKeys  = flag.Bool("list-trusted-keys", false, "List trusted manufacturer keys (voucher receiver) and exit")
	addTrustedKey    = flag.String("add-trusted-key", "", "Add a trusted manufacturer key: '<name>=<PEM file, did:key:... or did:web:...>' and exit")
	deleteTrustedKey = flag.String("delete-trusted-key", "", "Delete a trusted manufacturer key by fingerprint and exit")
)

func main() {
	flag.Parse()

	// Load configuration
	var err error
	config, err = LoadConfig(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error loading configuration: %v\n", err)
		os.Exit(1)
	}

	// Configure logging based on debug mode
	if *debug || config.Debug {
		slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelDebug})))
	} else {
		slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})))
	}

	// Handle key management flags
	if *generateOwnerKey || *printOwnerKey || *importOwnerKey != "" {
		if err := handleKeyManagement(); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	// Handle trusted key management flags
	if *listTrustedKeys || *addTrustedKey != "" || *deleteTrustedKey != "" {
		if err := handleTrustedKeyManagement(); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	// Handle voucher receiver token management flags
	if *listReceiverTokens || *addReceiverToken != "" || *deleteReceiverToken != "" || *cleanupExpiredTokens {
		if err := handleReceiverTokenManagement(); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	// Handle delegate commands
	if isDelegateCommand() {
		if err := runDelegateCommand(); err != nil {
			fmt.Fprintf(os.Stderr, "Delegate error: %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	// Handle pull command
	if *pullURL != "" || *pullDID != "" {
		ctx := context.Background()
		if err := runPullCommand(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "Pull error: %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	// Register event handler for DI and TO2 events
	fdo.RegisterEventHandler(fdo.EventHandlerFunc(func(ctx context.Context, event fdo.Event) {
		eventWebhook.HandleEvent(ctx, event)
		switch event.Type {
		case fdo.EventTypeDIStarted:
			fmt.Printf("🚀 DI Started: Device beginning initialization\n")

		case fdo.EventTypeDIAppStartReceived:
			fmt.Printf("📡 DI AppStart Received: Device connecting\n")

		case fdo.EventTypeDIVoucherCreated:
			if event.GUID != nil {
				fmt.Printf("📋 DI Voucher Created: Device %x\n", *event.GUID)
			}

		case fdo.EventTypeDICompleted:
			if event.GUID != nil {
				fmt.Printf("✅ DI Completed: Device %x successfully initialized\n", *event.GUID)

				// Access device info if available
				if data, ok := event.Data.(fdo.DIEventData); ok {
					fmt.Printf("   Device Info: %s\n", data.DeviceInfo)
				}
			}

		case fdo.EventTypeDIFailed:
			if event.GUID != nil {
				fmt.Printf("❌ DI Failed: Device %x - %v\n", *event.GUID, event.Error)
			} else {
				fmt.Printf("❌ DI Failed: %v\n", event.Error)
			}

		// case fdo.EventTypeTO1BlobNotFound:
		// 	if event.GUID != nil {
		// 		fmt.Printf("❌ TO1 RV BLOB NOT FOUND: Device %x attempted rendezvous without RV blob\n", *event.GUID)
		// 		fmt.Printf("   Error: %v\n", event.Error)
		// 		fmt.Printf("   Device needs TO0 registration or direct TO2 onboarding\n")
		// 	}

		case fdo.EventTypeTO2Started:
			if event.GUID != nil {
				fmt.Printf("🔐 TO2 Started: Device %x beginning onboarding\n", *event.GUID)
			}

		// case fdo.EventTypeTO2VoucherNotFound:
		// 	if event.GUID != nil {
		// 		fmt.Printf("❌ TO2 VOUCHER NOT FOUND: Device %x attempted onboarding without valid voucher\n", *event.GUID)
		// 		fmt.Printf("   Error: %v\n", event.Error)
		// 		fmt.Printf("   Expected voucher file: %s/%x.fdoov\n", config.DeviceStorage.VoucherDir, *event.GUID)
		// 	}

		// case fdo.EventTypeTO2VoucherInvalid:
		// 	if event.GUID != nil {
		// 		fmt.Printf("❌ TO2 VOUCHER INVALID: Device %x has invalid voucher\n", *event.GUID)
		// 		if data, ok := event.Data.(fdo.VoucherInvalidReason); ok {
		// 			fmt.Printf("   Reason: %s\n", data.Reason)
		// 		}
		// 		fmt.Printf("   Error: %v\n", event.Error)
		// 		if data, ok := event.Data.(fdo.VoucherInvalidReason); ok && data.Reason == "zero_entries" {
		// 			fmt.Printf("   ⚠ Voucher has zero entries - needs to be extended by owner before onboarding\n")
		// 		}
		// 	}

		case fdo.EventTypeTO2Completed:
			if event.GUID != nil {
				fmt.Printf("✅ TO2 Completed: Device %x successfully onboarded\n", *event.GUID)
			}

		case fdo.EventTypeTO2Failed:
			if event.GUID != nil {
				fmt.Printf("❌ TO2 Failed: Device %x - %v\n", *event.GUID, event.Error)
			} else {
				fmt.Printf("❌ TO2 Failed: %v\n", event.Error)
			}
		}
	}))

	// Handle special operations that don't start the server
	if err := handleSpecialOperations(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	// Validate required config values
	if config.Database.Path == "" {
		fmt.Fprintf(os.Stderr, "Error: Database path must be specified in config file\n")
		os.Exit(1)
	}

	ctx := context.Background()
	if err := runServer(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

// handleKeyManagement handles key management command-line flags
func handleKeyManagement() error {
	ctx := context.Background()

	// Open database
	state, err := sqlite.Open(config.Database.Path, config.Database.Password)
	if err != nil {
		return fmt.Errorf("error opening database: %w", err)
	}
	defer func() {
		if err := state.Close(); err != nil {
			slog.Error("Error closing database", "error", err)
		}
	}()

	// Generate new owner keys
	if *generateOwnerKey {
		fmt.Println("Generating new owner keys...")
		if err := generateOwnerKeys(state); err != nil {
			return fmt.Errorf("error generating owner keys: %w", err)
		}
		fmt.Println("\n✓ Owner keys generated successfully")
		return nil
	}

	// Print owner public keys
	if *printOwnerKey {
		return printOwnerPublicKeys(ctx, state)
	}

	// Import owner private key
	if *importOwnerKey != "" {
		return importOwnerPrivateKey(ctx, state, *importOwnerKey)
	}

	return nil
}

// handleSpecialOperations handles operations like printing keys, importing vouchers, etc.
func handleSpecialOperations() error {
	// Open database for operations that need it
	if config.Print.OwnerPublic != "" || config.Print.OwnerPrivate != "" || config.Print.OwnerChain != "" || config.Import.Voucher != "" {
		state, err := sqlite.Open(config.Database.Path, config.Database.Password)
		if err != nil {
			return fmt.Errorf("error opening database: %w", err)
		}
		defer func() {
			if err := state.Close(); err != nil {
				slog.Error("Error closing database", "error", err)
			}
		}()

		ctx := context.Background()

		// Print owner public key
		if config.Print.OwnerPublic != "" {
			return doPrintOwnerPubKey(ctx, state)
		}

		// Print owner private key
		if config.Print.OwnerPrivate != "" {
			return doPrintOwnerPrivKey(ctx, state)
		}

		// Print owner chain
		if config.Print.OwnerChain != "" {
			return doPrintOwnerChain(ctx, state)
		}

		// Import voucher
		if config.Import.Voucher != "" {
			return doImportVoucher(ctx, state)
		}
	}

	return nil
}

func runServer(ctx context.Context) error {
	// Open database
	state, err := sqlite.Open(config.Database.Path, config.Database.Password)
	if err != nil {
		return fmt.Errorf("error opening database: %w", err)
	}
	defer func() {
		if err := state.Close(); err != nil {
			slog.Error("Error closing database", "error", err)
		}
	}()

	eventWebhook = NewEventWebhook(config.EventWebhook, state.DB())
	if eventWebhook != nil {
		slog.Info("Event webhook enabled", "url", config.EventWebhook.URL)
		defer eventWebhook.Wait()
	}

	// Initialize device metadata table
	if err := InitDeviceMetadataTable(state.DB()); err != nil {
		return fmt.Errorf("error initializing device metadata table: %w", err)
	}

	// Initialize voucher receiver tables
	if err := InitVoucherReceiverTokensTable(state.DB()); err != nil {
		return fmt.Errorf("error initializing voucher receiver tokens table: %w", err)
	}
	if err := InitVoucherReceiverAuditTable(state.DB()); err != nil {
		return fmt.Errorf("error initializing voucher receiver audit table: %w", err)
	}
	if err := InitTrustedKeysTable(state.DB()); err != nil {
		return err
	}

	// Create vouchers and configs directories if they don't exist
	if err := os.MkdirAll(config.DeviceStorage.VoucherDir, 0755); err != nil {
		return fmt.Errorf("error creating voucher directory: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(config.DeviceStorage.ConfigDir, "devices"), 0755); err != nil {
		return fmt.Errorf("error creating device config directory: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(config.DeviceStorage.ConfigDir, "groups"), 0755); err != nil {
		return fmt.Errorf("error creating group config directory: %w", err)
	}

	// Create device storage manager
	deviceStorage := &DeviceStorageManager{
		VoucherDir: config.DeviceStorage.VoucherDir,
		ConfigDir:  config.DeviceStorage.ConfigDir,
		DB:         state,
		Config:     config,
	}

	// Generate keys if configured and keys don't exist in database
	if config.Manufacturing.InitKeysIfMissing {
		// Check if owner keys already exist
		ctx := context.Background()
		_, _, err := state.OwnerKey(ctx, protocol.Rsa2048RestrKeyType, 2048)
		keysExist := (err == nil)

		if !keysExist {
			log.Printf("Owner keys not found in database (error: %v), initializing...", err)
			fmt.Println("Initializing manufacturing station keys...")
			if err := generateKeys(state); err != nil {
				return fmt.Errorf("error generating keys: %w", err)
			}
			fmt.Println("Manufacturing station initialization completed")
		} else {
			log.Printf("✓ Owner keys found in database, skipping key generation")
		}
	}

	// If init-only mode, exit after key generation
	if *initOnly {
		return nil
	}

	// Validate payload and BMO files exist before starting server
	if err := validateFiles(); err != nil {
		return fmt.Errorf("file validation failed: %w", err)
	}

	// Handle resale protocol if GUID is specified
	if config.Resale.GUID != "" {
		if err := resell(ctx, state); err != nil {
			return err
		}
	}

	// Create TO0 dispatcher for voucher-header-driven RV registration
	dispatcher := NewTO0Dispatcher(config, state)

	// Start the main server
	return startServer(ctx, state, deviceStorage, dispatcher)
}

func generateKeys(state *sqlite.DB) error {
	// Generate manufacturing component keys (these act as the Device CA)
	rsa2048MfgKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	rsa3072MfgKey, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return err
	}
	ec256MfgKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	ec384MfgKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return err
	}

	// Generate CA certificates for manufacturing keys
	generateCA := func(key crypto.Signer) ([]*x509.Certificate, error) {
		template := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: "Manufacturing Station CA"},
			NotBefore:             time.Now(),
			NotAfter:              time.Now().Add(30 * 365 * 24 * time.Hour),
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
		if err != nil {
			return nil, err
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		return []*x509.Certificate{cert}, nil
	}

	rsa2048Chain, err := generateCA(rsa2048MfgKey)
	if err != nil {
		return err
	}
	rsa3072Chain, err := generateCA(rsa3072MfgKey)
	if err != nil {
		return err
	}
	ec256Chain, err := generateCA(ec256MfgKey)
	if err != nil {
		return err
	}
	ec384Chain, err := generateCA(ec384MfgKey)
	if err != nil {
		return err
	}

	// Add manufacturing keys to database
	if err := state.AddManufacturerKey(protocol.Rsa2048RestrKeyType, rsa2048MfgKey, rsa2048Chain); err != nil {
		return err
	}
	if err := state.AddManufacturerKey(protocol.RsaPkcsKeyType, rsa3072MfgKey, rsa3072Chain); err != nil {
		return err
	}
	if err := state.AddManufacturerKey(protocol.RsaPssKeyType, rsa3072MfgKey, rsa3072Chain); err != nil {
		return err
	}
	if err := state.AddManufacturerKey(protocol.Secp256r1KeyType, ec256MfgKey, ec256Chain); err != nil {
		return err
	}
	if err := state.AddManufacturerKey(protocol.Secp384r1KeyType, ec384MfgKey, ec384Chain); err != nil {
		return err
	}

	// Generate owner keys
	rsa2048OwnerKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	rsa3072OwnerKey, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return err
	}
	ec256OwnerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	ec384OwnerKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return err
	}

	// Generate owner certificates if requested
	var rsa2048OwnerCert, rsa3072OwnerCert, ec256OwnerCert, ec384OwnerCert []*x509.Certificate
	if config.Owner.GenerateCertificates {
		rsa2048OwnerCert, err = generateCA(rsa2048OwnerKey)
		if err != nil {
			return err
		}
		rsa3072OwnerCert, err = generateCA(rsa3072OwnerKey)
		if err != nil {
			return err
		}
		ec256OwnerCert, err = generateCA(ec256OwnerKey)
		if err != nil {
			return err
		}
		ec384OwnerCert, err = generateCA(ec384OwnerKey)
		if err != nil {
			return err
		}
	}

	if err := state.AddOwnerKey(protocol.Rsa2048RestrKeyType, rsa2048OwnerKey, rsa2048OwnerCert); err != nil {
		return err
	}
	if err := state.AddOwnerKey(protocol.RsaPkcsKeyType, rsa3072OwnerKey, rsa3072OwnerCert); err != nil {
		return err
	}
	if err := state.AddOwnerKey(protocol.RsaPssKeyType, rsa3072OwnerKey, rsa3072OwnerCert); err != nil {
		return err
	}
	if err := state.AddOwnerKey(protocol.Secp256r1KeyType, ec256OwnerKey, ec256OwnerCert); err != nil {
		return err
	}
	if err := state.AddOwnerKey(protocol.Secp384r1KeyType, ec384OwnerKey, ec384OwnerCert); err != nil {
		return err
	}

	// Print owner public keys in PEM format for DI usage
	fmt.Println("\n========================================")
	fmt.Println("OWNER PUBLIC KEYS (PEM Format)")
	fmt.Println("========================================")
	fmt.Println("\nUse these keys in your DI manufacturing station config (owner_signover.static_public_key):")
	fmt.Println()

	// Helper to encode public key as PEM
	encodePEM := func(key crypto.PublicKey, label string) error {
		der, err := x509.MarshalPKIXPublicKey(key)
		if err != nil {
			return err
		}
		fmt.Printf("--- %s ---\n", label)
		if err := pem.Encode(os.Stdout, &pem.Block{
			Type:  "PUBLIC KEY",
			Bytes: der,
		}); err != nil {
			return err
		}
		fmt.Println()
		return nil
	}

	if err := encodePEM(rsa2048OwnerKey.Public(), "RSA2048"); err != nil {
		return err
	}
	if err := encodePEM(rsa3072OwnerKey.Public(), "RSA3072"); err != nil {
		return err
	}
	if err := encodePEM(ec256OwnerKey.Public(), "SECP256R1"); err != nil {
		return err
	}
	if err := encodePEM(ec384OwnerKey.Public(), "SECP384R1"); err != nil {
		return err
	}

	fmt.Println("========================================")
	fmt.Println("Copy one of the above keys (including BEGIN/END lines) into your")
	fmt.Println("DI manufacturing station config at: owner_signover.static_public_key")
	fmt.Println("========================================")

	fmt.Println("All keys generated successfully")
	return nil
}

// generateOwnerKeys generates only owner keys (without manufacturing keys)
func generateOwnerKeys(state *sqlite.DB) error {
	ctx := context.Background()

	// Generate owner keys
	rsa2048OwnerKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	rsa3072OwnerKey, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return err
	}
	ec256OwnerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	ec384OwnerKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return err
	}

	// Add owner keys to database
	if err := state.AddOwnerKey(protocol.Rsa2048RestrKeyType, rsa2048OwnerKey, nil); err != nil {
		return err
	}
	if err := state.AddOwnerKey(protocol.RsaPkcsKeyType, rsa3072OwnerKey, nil); err != nil {
		return err
	}
	if err := state.AddOwnerKey(protocol.RsaPssKeyType, rsa3072OwnerKey, nil); err != nil {
		return err
	}
	if err := state.AddOwnerKey(protocol.Secp256r1KeyType, ec256OwnerKey, nil); err != nil {
		return err
	}
	if err := state.AddOwnerKey(protocol.Secp384r1KeyType, ec384OwnerKey, nil); err != nil {
		return err
	}

	// Print owner public keys in PEM format
	return printOwnerPublicKeys(ctx, state)
}

// printOwnerPublicKeys prints all owner public keys in PEM format
func printOwnerPublicKeys(ctx context.Context, state *sqlite.DB) error {
	fmt.Println("\n========================================")
	fmt.Println("OWNER PUBLIC KEYS (PEM Format)")
	fmt.Println("========================================")
	fmt.Println("\nUse these keys in your DI manufacturing station config (owner_signover.static_public_key):")
	fmt.Println()

	// Helper to encode public key as PEM
	encodePEM := func(key crypto.PublicKey, label string) error {
		der, err := x509.MarshalPKIXPublicKey(key)
		if err != nil {
			return err
		}
		fmt.Printf("--- %s ---\n", label)
		if err := pem.Encode(os.Stdout, &pem.Block{
			Type:  "PUBLIC KEY",
			Bytes: der,
		}); err != nil {
			return err
		}
		fmt.Println()
		return nil
	}

	// Get and print each key type
	keyTypes := []struct {
		keyType protocol.KeyType
		label   string
	}{
		{protocol.Rsa2048RestrKeyType, "RSA2048"},
		{protocol.RsaPkcsKeyType, "RSA3072"},
		{protocol.Secp256r1KeyType, "SECP256R1"},
		{protocol.Secp384r1KeyType, "SECP384R1"},
	}

	for _, kt := range keyTypes {
		key, _, err := state.OwnerKey(ctx, kt.keyType, 3072)
		if err != nil {
			fmt.Printf("Warning: Could not retrieve %s key: %v\n", kt.label, err)
			continue
		}
		if err := encodePEM(key.Public(), kt.label); err != nil {
			return err
		}
	}

	fmt.Println()
	fmt.Println("========================================")
	fmt.Println("Copy one of the above keys (including BEGIN/END lines) into your")
	fmt.Println("DI manufacturing station config at: owner_signover.static_public_key")
	fmt.Println("========================================")

	return nil
}

// importOwnerPrivateKey imports an owner private key from a PEM file
func importOwnerPrivateKey(ctx context.Context, state *sqlite.DB, pemFile string) error {
	// Read PEM file
	pemData, err := os.ReadFile(pemFile)
	if err != nil {
		return fmt.Errorf("error reading PEM file: %w", err)
	}

	// Decode PEM block
	block, _ := pem.Decode(pemData)
	if block == nil {
		return fmt.Errorf("failed to decode PEM block")
	}

	// Parse private key
	var privKey crypto.Signer
	var keyType protocol.KeyType

	// Try parsing as different key types
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		switch k := key.(type) {
		case *rsa.PrivateKey:
			privKey = k
			if k.N.BitLen() == 2048 {
				keyType = protocol.Rsa2048RestrKeyType
			} else {
				keyType = protocol.RsaPkcsKeyType
			}
		case *ecdsa.PrivateKey:
			privKey = k
			if k.Curve == elliptic.P256() {
				keyType = protocol.Secp256r1KeyType
			} else if k.Curve == elliptic.P384() {
				keyType = protocol.Secp384r1KeyType
			} else {
				return fmt.Errorf("unsupported EC curve")
			}
		default:
			return fmt.Errorf("unsupported key type in PKCS8")
		}
	} else if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		privKey = key
		if key.N.BitLen() == 2048 {
			keyType = protocol.Rsa2048RestrKeyType
		} else {
			keyType = protocol.RsaPkcsKeyType
		}
	} else if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		privKey = key
		if key.Curve == elliptic.P256() {
			keyType = protocol.Secp256r1KeyType
		} else if key.Curve == elliptic.P384() {
			keyType = protocol.Secp384r1KeyType
		} else {
			return fmt.Errorf("unsupported EC curve")
		}
	} else {
		return fmt.Errorf("failed to parse private key")
	}

	// Replace any existing key of this type (owner_keys uses INSERT OR IGNORE, and EC keys
	// have a NULL rsa_bits, so a plain add would keep the old key or create a duplicate row).
	if _, err := state.DB().ExecContext(ctx, `DELETE FROM owner_keys WHERE type = ?`, int(keyType)); err != nil {
		return fmt.Errorf("error removing existing %s owner key: %w", keyType, err)
	}
	// Add to database
	if err := state.AddOwnerKey(keyType, privKey, nil); err != nil {
		return fmt.Errorf("error adding owner key to database: %w", err)
	}

	fmt.Printf("✓ Successfully imported %s owner private key\n", keyType)
	return nil
}

// handleReceiverTokenManagement handles voucher receiver token management CLI commands
func handleReceiverTokenManagement() error {
	ctx := context.Background()

	// Open database
	state, err := sqlite.Open(config.Database.Path, config.Database.Password)
	if err != nil {
		return fmt.Errorf("error opening database: %w", err)
	}
	defer func() {
		if err := state.Close(); err != nil {
			slog.Error("Error closing database", "error", err)
		}
	}()

	// Initialize tables if needed
	if err := InitVoucherReceiverTokensTable(state.DB()); err != nil {
		return fmt.Errorf("error initializing receiver tokens table: %w", err)
	}
	if err := InitVoucherReceiverAuditTable(state.DB()); err != nil {
		return fmt.Errorf("error initializing receiver audit table: %w", err)
	}

	tokenManager := NewVoucherReceiverTokenManager(state.DB())

	// Handle list tokens
	if *listReceiverTokens {
		return doListReceiverTokens(ctx, tokenManager)
	}

	// Handle add token
	if *addReceiverToken != "" {
		return doAddReceiverToken(ctx, tokenManager, *addReceiverToken)
	}

	// Handle delete token
	if *deleteReceiverToken != "" {
		return doDeleteReceiverToken(ctx, tokenManager, *deleteReceiverToken)
	}

	// Handle cleanup expired tokens
	if *cleanupExpiredTokens {
		return doCleanupExpiredTokens(ctx, tokenManager)
	}

	return nil
}

// doListReceiverTokens lists all receiver tokens
func doListReceiverTokens(ctx context.Context, tokenManager *VoucherReceiverTokenManager) error {
	tokens, err := tokenManager.ListReceiverTokens(ctx)
	if err != nil {
		return fmt.Errorf("failed to list tokens: %w", err)
	}

	if len(tokens) == 0 {
		fmt.Println("No voucher receiver tokens found.")
		return nil
	}

	fmt.Printf("Voucher Receiver Tokens (%d total):\n\n", len(tokens))
	for _, token := range tokens {
		fmt.Printf("Token: %s\n", token.Token)
		fmt.Printf("  Description: %s\n", token.Description)
		fmt.Printf("  Created: %s\n", token.CreatedAt.Format(time.RFC3339))
		if token.ExpiresAt != nil {
			fmt.Printf("  Expires: %s", token.ExpiresAt.Format(time.RFC3339))
			if token.IsExpired {
				fmt.Printf(" (EXPIRED)")
			}
			fmt.Println()
		} else {
			fmt.Printf("  Expires: Never\n")
		}
		fmt.Println()
	}

	return nil
}

// doAddReceiverToken adds a new receiver token
func doAddReceiverToken(ctx context.Context, tokenManager *VoucherReceiverTokenManager, argStr string) error {
	// Parse arguments: <token> <description> <expires_hours>
	parts := strings.Fields(argStr)
	if len(parts) < 3 {
		return fmt.Errorf("invalid arguments: expected '<token> <description> <expires_hours>'")
	}

	token := parts[0]
	expiresHoursStr := parts[len(parts)-1]
	description := strings.Join(parts[1:len(parts)-1], " ")

	expiresHours, err := strconv.Atoi(expiresHoursStr)
	if err != nil {
		return fmt.Errorf("invalid expires_hours: %w", err)
	}

	if expiresHours < 0 {
		return fmt.Errorf("expires_hours must be >= 0 (0 = never expires)")
	}

	if err := tokenManager.AddReceiverToken(ctx, token, description, expiresHours); err != nil {
		return fmt.Errorf("failed to add token: %w", err)
	}

	fmt.Printf("✓ Successfully added voucher receiver token\n")
	fmt.Printf("  Token: %s\n", token)
	fmt.Printf("  Description: %s\n", description)
	if expiresHours > 0 {
		expiresAt := time.Now().Add(time.Duration(expiresHours) * time.Hour)
		fmt.Printf("  Expires: %s (%d hours)\n", expiresAt.Format(time.RFC3339), expiresHours)
	} else {
		fmt.Printf("  Expires: Never\n")
	}

	return nil
}

// doDeleteReceiverToken deletes a receiver token
func doDeleteReceiverToken(ctx context.Context, tokenManager *VoucherReceiverTokenManager, token string) error {
	if err := tokenManager.DeleteReceiverToken(ctx, token); err != nil {
		return fmt.Errorf("failed to delete token: %w", err)
	}

	fmt.Printf("✓ Successfully deleted voucher receiver token: %s\n", token)
	return nil
}

// doCleanupExpiredTokens removes all expired tokens
func doCleanupExpiredTokens(ctx context.Context, tokenManager *VoucherReceiverTokenManager) error {
	count, err := tokenManager.CleanupExpiredTokens(ctx)
	if err != nil {
		return fmt.Errorf("failed to cleanup expired tokens: %w", err)
	}

	fmt.Printf("✓ Cleaned up %d expired voucher receiver token(s)\n", count)
	return nil
}

func validateFiles() error {
	// Validate payload files
	if config.FSIM.PayloadFile != "" {
		if _, err := os.Stat(config.FSIM.PayloadFile); err != nil {
			return fmt.Errorf("payload file not found: %s", config.FSIM.PayloadFile)
		}
	}

	for _, payloadSpec := range config.FSIM.PayloadFiles {
		parts := strings.SplitN(payloadSpec, ":", 2)
		if len(parts) != 2 {
			return fmt.Errorf("invalid payload specification %q: expected type:file format", payloadSpec)
		}
		filePath := parts[1]
		if _, err := os.Stat(filePath); err != nil {
			return fmt.Errorf("payload file not found: %s", filePath)
		}
	}

	// Validate BMO files
	if config.FSIM.BMOFile != "" {
		if _, err := os.Stat(config.FSIM.BMOFile); err != nil {
			return fmt.Errorf("BMO file not found: %s", config.FSIM.BMOFile)
		}
	}

	for _, bmoSpec := range config.FSIM.BMOFiles {
		parsed, err := parseBMOSpec(bmoSpec)
		if err != nil {
			return fmt.Errorf("invalid BMO specification: %w", err)
		}
		// Only validate file existence for inline mode
		if parsed.Mode == bmoModeInline {
			if _, err := os.Stat(parsed.FilePath); err != nil {
				return fmt.Errorf("BMO file not found: %s", parsed.FilePath)
			}
		}
	}

	return nil
}

func startServer(ctx context.Context, state *sqlite.DB, deviceStorage *DeviceStorageManager, dispatcher *TO0Dispatcher) error {
	// Normalize address
	extAddr := config.Server.ExtAddr
	if extAddr == "" {
		extAddr = config.Server.Addr
	}

	// Parse RV replacement policy
	replacementPolicy, err := fdo.ParseVoucherReplacementPolicy(config.TO0.ReplacementPolicy)
	if err != nil {
		return fmt.Errorf("invalid rv-replacement-policy: %w", err)
	}

	// RV Info — build from config.Rendezvous.Entries if present, else fall back
	// to the server's external address (for self-hosted DI+RV combined mode).
	var rvInfo [][]protocol.RvInstruction
	if len(config.Rendezvous.Entries) > 0 {
		rvInfo, err = rendezvousEntriesToRvInfo()
	} else {
		rvInfo, err = extAddrToRvInfo()
	}
	if err != nil {
		return err
	}

	// Test RVDelay by introducing a delay before TO1
	rvInfo = append([][]protocol.RvInstruction{{{Variable: protocol.RVDelaysec, Value: mustMarshal(config.TO0.Delay)}}}, rvInfo...)

	// Create FDO responder — pass dispatcher for AfterVoucherPersist
	handler, err := newHandler(ctx, rvInfo, state, deviceStorage, replacementPolicy, dispatcher)
	if err != nil {
		return err
	}

	// Set up HTTP server
	mux := http.NewServeMux()
	mux.Handle("POST /fdo/{fdoVer}/msg/{msg}", handler)
	if config.DeviceConfigProvider.URL != "" {
		mux.HandleFunc("POST /api/v1/device-config/{guid}/prefetch", prefetchHandler(config.DeviceConfigProvider.Token, deviceStorage))
	}

	// Set up DID document serving — must happen before voucher receiver and pull service
	// because FDOKeyAuth for both push and pull requires the owner signing key.
	var didSigner crypto.Signer
	var didIdentity *DIDIdentity
	if config.DID.ServeDocument || config.PullService.Enabled || config.VoucherReceiver.Enabled {
		var didErr error
		didIdentity, didErr = buildDIDIdentity(ctx, config, mux, state)
		if didErr != nil {
			slog.Warn("DID setup failed (FDOKeyAuth will not be available for push/pull)", "error", didErr)
		} else {
			didSigner = didIdentity.Signer
		}
	}
	setupAdminAPI(config, mux, state, didIdentity, deviceStorage.Voucher)

	// Add voucher receiver endpoint if enabled (FDOKeyAuth primary + Bearer fallback)
	if config.VoucherReceiver.Enabled {
		setupVoucherReceiver(config, mux, state, didSigner, deviceStorage, dispatcher)
	}

	// Set up PullAuth service
	if config.PullService.Enabled && didSigner != nil {
		setupPullService(config, mux, didSigner, deviceStorage.VoucherDir)
	}

	srv := &http.Server{
		Addr:              config.Server.Addr,
		Handler:           mux,
		ReadHeaderTimeout: 3 * time.Second,
	}

	// Listen and serve
	lis, err := net.Listen("tcp", config.Server.Addr)
	if err != nil {
		return fmt.Errorf("error listening on %s: %w", config.Server.Addr, err)
	}
	defer func() { _ = lis.Close() }()

	// Start TO0 dispatcher background processing
	dispatchCtx, dispatchCancel := context.WithCancel(ctx)
	defer dispatchCancel()
	if !config.TO0.Bypass {
		dispatcher.Start(dispatchCtx)
		defer dispatcher.Stop()
	}

	// Handle CLI TO0 registration for a specific GUID at startup
	if config.TO0.GUID != "" {
		if err := dispatcher.RegisterVoucherByGUID(ctx, config.TO0.GUID); err != nil {
			slog.Error("TO0 CLI registration failed", "guid", config.TO0.GUID, "error", err)
		}
	}

	slog.Info("FDO Manufacturing Station starting",
		"local", lis.Addr().String(),
		"external", extAddr,
		"mode", "full-server")

	// Start server in goroutine to monitor context cancellation
	errChan := make(chan error, 1)
	go func() {
		if config.Server.UseTLS {
			// TODO: Implement TLS support
			errChan <- srv.Serve(lis)
		} else {
			errChan <- srv.Serve(lis)
		}
	}()

	// Wait for context cancellation or server error
	select {
	case <-ctx.Done():
		slog.Info("Shutting down manufacturing station...")
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			slog.Error("Server shutdown error", "error", err)
			return err
		}
		slog.Info("Manufacturing station stopped")
		return ctx.Err()
	case err := <-errChan:
		return err
	}
}

// Helper functions for key operations (from server.go)

func doPrintOwnerPubKey(ctx context.Context, state *sqlite.DB) error {
	keyType, err := protocol.ParseKeyType(config.Print.OwnerPublic)
	if err != nil {
		return fmt.Errorf("%w: see usage", err)
	}
	key, _, err := state.OwnerKey(ctx, keyType, 3072) // Always use 3072-bit for RSA PKCS/PSS
	if err != nil {
		return err
	}
	fmt.Printf("%s\n", fdo.KeyToString(key.Public()))
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return err
	}
	return pem.Encode(os.Stdout, &pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: der,
	})
}

func doPrintOwnerPrivKey(ctx context.Context, state *sqlite.DB) error {
	var pemBlock *pem.Block
	keyType, err := protocol.ParseKeyType(config.Print.OwnerPrivate)
	if err != nil {
		return fmt.Errorf("%w: see usage", err)
	}
	key, _, err := state.OwnerKey(ctx, keyType, 3072)
	if err != nil {
		return err
	}

	switch k := key.(type) {
	case *rsa.PrivateKey:
		der := x509.MarshalPKCS1PrivateKey(k)
		pemBlock = &pem.Block{
			Type:  "PRIVATE KEY",
			Bytes: der,
		}
	case *ecdsa.PrivateKey:
		der, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			return err
		}
		pemBlock = &pem.Block{
			Type:  "EC PRIVATE KEY",
			Bytes: der,
		}
	default:
		return fmt.Errorf("unknown owner key type %T", key)
	}

	return pem.Encode(os.Stdout, pemBlock)
}

func doPrintOwnerChain(ctx context.Context, state *sqlite.DB) error {
	keyType, err := protocol.ParseKeyType(config.Print.OwnerChain)
	if err != nil {
		return fmt.Errorf("%w: see usage", err)
	}
	_, chain, err := state.OwnerKey(ctx, keyType, 3072)
	if err != nil {
		return err
	}
	fmt.Println(fdo.CertChainToString("CERTIFICATE", chain))
	return nil
}

func doImportVoucher(ctx context.Context, state *sqlite.DB) error {
	// Parse voucher
	pemVoucher, err := os.ReadFile(filepath.Clean(config.Import.Voucher))
	if err != nil {
		return err
	}
	blk, _ := pem.Decode(pemVoucher)
	if blk == nil {
		return fmt.Errorf("invalid PEM encoded file: %s", config.Import.Voucher)
	}
	if blk.Type != "OWNERSHIP VOUCHER" {
		return fmt.Errorf("expected PEM block of ownership voucher type, found %s", blk.Type)
	}
	var ov fdo.Voucher
	if err := cbor.Unmarshal(blk.Bytes, &ov); err != nil {
		return fmt.Errorf("error parsing voucher: %w", err)
	}

	// Check that voucher owner key matches
	expectedPubKey, err := ov.OwnerPublicKey()
	if err != nil {
		return fmt.Errorf("error parsing owner public key from voucher: %w", err)
	}
	ownerKey, _, err := state.OwnerKey(ctx, ov.Header.Val.ManufacturerKey.Type, 3072) // Always use 3072-bit for RSA PKCS/PSS
	if err != nil {
		return fmt.Errorf("error getting owner key: %w", err)
	}
	if !ownerKey.Public().(interface{ Equal(crypto.PublicKey) bool }).Equal(expectedPubKey) {
		return fmt.Errorf("owner key in database does not match the owner of the voucher")
	}

	// Store voucher
	return state.AddVoucher(ctx, &ov)
}

func rendezvousEntriesToRvInfo() ([][]protocol.RvInstruction, error) {
	var rvInfo [][]protocol.RvInstruction
	for _, entry := range config.Rendezvous.Entries {
		prot := protocol.RVProtHTTP
		if strings.EqualFold(entry.Scheme, "https") {
			prot = protocol.RVProtHTTPS
		}
		directive := []protocol.RvInstruction{{Variable: protocol.RVProtocol, Value: mustMarshal(prot)}}

		host := entry.Host
		if host == "" {
			directive = append(directive, protocol.RvInstruction{Variable: protocol.RVIPAddress, Value: mustMarshal(net.IP{127, 0, 0, 1})})
		} else if hostIP := net.ParseIP(host); hostIP != nil {
			directive = append(directive, protocol.RvInstruction{Variable: protocol.RVIPAddress, Value: mustMarshal(hostIP)})
		} else {
			directive = append(directive, protocol.RvInstruction{Variable: protocol.RVDns, Value: mustMarshal(host)})
		}

		if entry.Port > 0 {
			directive = append(directive, protocol.RvInstruction{Variable: protocol.RVDevPort, Value: mustMarshal(uint16(entry.Port))})
		}

		if config.TO0.Bypass {
			directive = append(directive, protocol.RvInstruction{Variable: protocol.RVBypass})
		}

		rvInfo = append(rvInfo, directive)
	}
	if len(rvInfo) == 0 {
		return nil, fmt.Errorf("no rendezvous entries configured")
	}
	return rvInfo, nil
}

func extAddrToRvInfo() ([][]protocol.RvInstruction, error) {
	prot := protocol.RVProtHTTP
	if config.Server.UseTLS {
		prot = protocol.RVProtHTTPS
	}
	rvInfo := [][]protocol.RvInstruction{{{Variable: protocol.RVProtocol, Value: mustMarshal(prot)}}}
	host, portStr, err := net.SplitHostPort(config.Server.ExtAddr)
	if err != nil {
		return nil, fmt.Errorf("invalid external addr: %w", err)
	}
	if host == "" {
		rvInfo[0] = append(rvInfo[0], protocol.RvInstruction{Variable: protocol.RVIPAddress, Value: mustMarshal(net.IP{127, 0, 0, 1})})
	} else if hostIP := net.ParseIP(host); hostIP.To4() != nil || hostIP.To16() != nil {
		rvInfo[0] = append(rvInfo[0], protocol.RvInstruction{Variable: protocol.RVIPAddress, Value: mustMarshal(hostIP)})
	} else {
		rvInfo[0] = append(rvInfo[0], protocol.RvInstruction{Variable: protocol.RVDns, Value: mustMarshal(host)})
	}
	portNum, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("invalid external port: %w", err)
	}
	port := uint16(portNum)
	rvInfo[0] = append(rvInfo[0], protocol.RvInstruction{Variable: protocol.RVDevPort, Value: mustMarshal(port)})
	if config.TO0.Bypass {
		rvInfo[0] = append(rvInfo[0], protocol.RvInstruction{Variable: protocol.RVBypass})
	}
	return rvInfo, nil
}

func resell(ctx context.Context, state *sqlite.DB) error {
	// Parse resale-guid config
	guidBytes, err := hex.DecodeString(strings.ReplaceAll(config.Resale.GUID, "-", ""))
	if err != nil {
		return fmt.Errorf("error parsing GUID of voucher to resell: %w", err)
	}
	if len(guidBytes) != 16 {
		return fmt.Errorf("error parsing GUID of voucher to resell: must be 16 bytes")
	}
	var guid protocol.GUID
	copy(guid[:], guidBytes)

	// Parse next owner key
	if config.Resale.Key == "" {
		return fmt.Errorf("resale-guid depends on resale-key being set")
	}
	keyBytes, err := os.ReadFile(filepath.Clean(config.Resale.Key))
	if err != nil {
		return fmt.Errorf("error reading next owner key file: %w", err)
	}
	blk, _ := pem.Decode(keyBytes)
	if blk == nil {
		return fmt.Errorf("invalid PEM file: %s", config.Resale.Key)
	}
	nextOwner, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return fmt.Errorf("error parsing x.509 public key: %w", err)
	}

	// Perform resale protocol
	extended, err := (&fdo.TO2Server{
		Vouchers:        state,
		OwnerKeys:       state,
		DelegateKeys:    state,
		OnboardDelegate: config.Delegate.Onboard,
		RvDelegate:      config.Delegate.RV,
	}).Resell(ctx, guid, nextOwner, nil)
	if err != nil {
		return fmt.Errorf("resale protocol: %w", err)
	}
	ovBytes, err := cbor.Marshal(extended)
	if err != nil {
		return fmt.Errorf("resale protocol: error marshaling voucher: %w", err)
	}
	return pem.Encode(os.Stdout, &pem.Block{
		Type:  "OWNERSHIP VOUCHER",
		Bytes: ovBytes,
	})
}

func mustMarshal(v any) []byte {
	data, err := cbor.Marshal(v)
	if err != nil {
		panic(err.Error())
	}
	return data
}

func tlsTransport(addr string, certs []*x509.Certificate) fdo.Transport {
	// Create HTTP transport
	httpTransport := &transport.Transport{}
	return httpTransport
}

// WiFiConfigEntry represents a single WiFi network in the JSON config file
type WiFiConfigEntry struct {
	Version    string `json:"version"`
	NetworkID  string `json:"network_id"`
	SSID       string `json:"ssid"`
	AuthType   int    `json:"auth_type"`
	Password   string `json:"password"`
	TrustLevel int    `json:"trust_level"`
	NeedsCert  bool   `json:"needs_cert"`
}

// loadWiFiConfig loads WiFi network configurations from a JSON file
func loadWiFiConfig(filePath string) (*fsim.WiFiOwner, error) {
	data, err := readPayloadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to read WiFi config file: %w", err)
	}

	var entries []WiFiConfigEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, fmt.Errorf("failed to parse WiFi config JSON: %w", err)
	}

	wifiOwner := &fsim.WiFiOwner{}
	for _, entry := range entries {
		network := &fsim.WiFiNetwork{
			Version:    entry.Version,
			NetworkID:  entry.NetworkID,
			SSID:       entry.SSID,
			AuthType:   entry.AuthType,
			Password:   []byte(entry.Password),
			TrustLevel: entry.TrustLevel,
		}
		wifiOwner.AddNetwork(network)

		// If this is an enterprise network that needs a certificate, add a fake cert and CA bundle
		if entry.NeedsCert && entry.AuthType == 3 {
			fakeCert := []byte("-----BEGIN CERTIFICATE-----\n" +
				"MIIDXTCCAkWgAwIBAgIJAKL0UG+mRKKzMA0GCSqGSIb3DQEBCwUAMEUxCzAJBgNV\n" +
				"BAYTAkFVMRMwEQYDVQQIDApTb21lLVN0YXRlMSEwHwYDVQQKDBhJbnRlcm5ldCBX\n" +
				"aWRnaXRzIFB0eSBMdGQwHhcNMjQwMTAxMDAwMDAwWhcNMjUwMTAxMDAwMDAwWjBF\n" +
				"-----END CERTIFICATE-----\n")

			cert := fsim.WiFiCertificate{
				NetworkID: entry.NetworkID,
				SSID:      entry.SSID,
				CertRole:  0, // client certificate
				CertData:  fakeCert,
				Metadata: map[string]any{
					"cert_type": "x509",
					"format":    "pem",
				},
			}
			wifiOwner.AddCertificate(cert)

			// Add fake CA bundle (root CA certificate)
			fakeCA := []byte("-----BEGIN CERTIFICATE-----\n" +
				"MIIDQTCCAimgAwIBAgITBmyfz5m/jAo54vB4ikPmljZbyjANBgkqhkiG9w0BAQsF\n" +
				"ADA5MQswCQYDVQQGEwJVUzEPMA0GA1UEChMGQW1hem9uMRkwFwYDVQQDExBBbWF6\n" +
				"b24gUm9vdCBDQSAxMB4XDTE1MDUyNjAwMDAwMFoXDTM4MDExNzAwMDAwMFowOTEL\n" +
				"MAkGA1UEBhMCVVMxDzANBgNVBAoTBkFtYXpvbjEZMBcGA1UEAxMQQW1hem9uIFJv\n" +
				"-----END CERTIFICATE-----\n")

			caBundle := fsim.WiFiCABundle{
				NetworkID: entry.NetworkID,
				BundleID:  "root-ca",
				CAData:    fakeCA,
				Metadata: map[string]any{
					"cert_type": "x509",
					"format":    "pem",
				},
			}
			wifiOwner.AddCABundle(caBundle)
		}
	}

	return wifiOwner, nil
}

// newHandler creates the FDO handler with all functionality
func newHandler(ctx context.Context, rvInfo [][]protocol.RvInstruction, state *sqlite.DB, deviceStorage *DeviceStorageManager, replacementPolicy fdo.VoucherReplacementPolicy, dispatcher *TO0Dispatcher) (*transport.Handler, error) {
	aio := fdo.AllInOne{
		DIAndOwner:         state,
		RendezvousAndOwner: withOwnerAddrs{DB: state, RVInfo: rvInfo},
	}
	autoExtend := aio.Extend

	// Use the TO0 dispatcher to register RV blobs after DI voucher creation,
	// unless RV bypass is set (direct TO2 mode).
	var autoTO0 func(context.Context, fdo.Voucher) error
	if !config.TO0.Bypass && dispatcher != nil {
		autoTO0 = dispatcher.SubmitVoucherFunc()
	}

	// Use Manufacturer key as device certificate authority
	deviceCAKey, deviceCAChain, err := state.ManufacturerKey(ctx, protocol.Secp384r1KeyType, 0)
	if err != nil {
		return nil, fmt.Errorf("error getting manufacturer key for use as device certificate authority: %w", err)
	}

	return &transport.Handler{
		Tokens: state,
		DIResponder: &fdo.DIServer[custom.DeviceMfgInfo]{
			Session:               state,
			Vouchers:              deviceStorage, // Use deviceStorage for voucher operations
			SignDeviceCertificate: custom.SignDeviceCertificate(deviceCAKey, deviceCAChain),
			DeviceInfo: func(ctx context.Context, info *custom.DeviceMfgInfo, _ []*x509.Certificate) (string, protocol.PublicKey, error) {
				// Always use RSA 3072 for non 2048 restricted key type. In a
				// real implementation, the manufacturing server must ensure
				// that the device has the capability to process such crypto
				// (including SHA-384 hashes).
				mfgKey, mfgChain, err := state.ManufacturerKey(ctx, info.KeyType, 3072)
				if err != nil {
					return "", protocol.PublicKey{}, err
				}
				mfgPubKey, err := encodePublicKey(info.KeyType, info.KeyEncoding, mfgKey.Public(), mfgChain)
				if err != nil {
					return "", protocol.PublicKey{}, err
				}
				return info.DeviceInfo, *mfgPubKey, nil
			},
			BeforeVoucherPersist: autoExtend,
			AfterVoucherPersist:  autoTO0,
			RvInfo:               func(context.Context, *fdo.Voucher) ([][]protocol.RvInstruction, error) { return rvInfo, nil },
		},
		TO0Responder: &fdo.TO0Server{
			Session:                  state,
			RVBlobs:                  state,
			VoucherReplacementPolicy: replacementPolicy,
		},
		TO1Responder: &fdo.TO1Server{
			Session: state,
			// Unknown devices: fetch the voucher from voucher_source and self-register (rendezvous
			// and owner are the same service here).
			RVBlobs: withOwnerAddrs{DB: state, RVInfo: rvInfo, VoucherSource: config.VoucherSource, Register: aio.RegisterOwnerAddr},
		},
		TO2Responder: &fdo.TO2Server{
			Session:         state,
			Modules:         moduleStateMachines{DB: state, DeviceStorage: deviceStorage, states: make(map[string]*moduleStateMachineState)},
			Vouchers:        deviceStorage, // Use deviceStorage for voucher operations
			OwnerKeys:       state,
			DelegateKeys:    state,
			RvInfo:          func(context.Context, fdo.Voucher) ([][]protocol.RvInstruction, error) { return rvInfo, nil },
			OnboardDelegate: config.Delegate.Onboard,
			RvDelegate:      config.Delegate.RV,
			ReuseCredential: func(context.Context, fdo.Voucher) (bool, error) { return config.VoucherManagement.ReuseCredential, nil },
			SingleSidedMode: config.FSIM.SingleSidedWiFi,
		},
	}, nil
}

type withOwnerAddrs struct {
	*sqlite.DB
	RVInfo [][]protocol.RvInstruction
	// Optional: on a TO1 lookup for an unknown device, fetch its voucher from the shared voucher
	// store and register a rendezvous blob for it (e.g. vouchers assigned to another FDO service).
	VoucherSource VoucherSourceConfig
	// Register creates the local RV blob for a voucher (fdo.AllInOne.RegisterOwnerAddr).
	Register func(context.Context, fdo.Voucher) error
}

// RVBlob wraps the database lookup with on-demand voucher_source registration.
func (s withOwnerAddrs) RVBlob(ctx context.Context, guid protocol.GUID) (*cose.Sign1[protocol.To1d, []byte], *fdo.Voucher, error) {
	blob, ov, err := s.DB.RVBlob(ctx, guid)
	if err == nil || s.VoucherSource.URL == "" || s.Register == nil || !errors.Is(err, fdo.ErrNotFound) {
		return blob, ov, err
	}
	v, info, srcErr := fetchVoucherAndInfoFromSource(ctx, s.VoucherSource, guid)
	if srcErr != nil {
		return nil, nil, err
	}
	log.Printf("TO1: voucher for %x fetched from voucher_source (serial %q); registering RV blob", guid[:], info.Serial)
	if addErr := s.AddVoucher(ctx, v); addErr != nil {
		log.Printf("TO1: caching voucher: %v", addErr)
	}
	if _, e := s.DB.DB().ExecContext(ctx, `INSERT INTO voucher_receiver_audit (guid, serial, model, manufacturer, source_ip, token_used, received_at, file_size) VALUES (?, ?, ?, '', 'voucher_source', '', ?, 0)`,
		guid[:], info.Serial, info.Model, time.Now().UnixMicro()); e != nil {
		log.Printf("TO1: recording voucher_source metadata: %v", e)
	}
	if regErr := s.Register(ctx, *v); regErr != nil {
		log.Printf("TO1: registering RV blob for %x: %v", guid[:], regErr)
		return nil, nil, err
	}
	if blob, ov, err = s.DB.RVBlob(ctx, guid); err == nil {
		return blob, ov, nil
	}
	return nil, nil, err
}

func (s withOwnerAddrs) OwnerAddrs(context.Context, fdo.Voucher) ([]protocol.RvTO2Addr, time.Duration, error) {
	var autoTO0Addrs []protocol.RvTO2Addr
	for _, directive := range protocol.ParseDeviceRvInfo(s.RVInfo) {
		if directive.Bypass {
			continue
		}

		for _, url := range directive.URLs {
			to1Host := url.Hostname()
			to1Port, err := strconv.ParseUint(url.Port(), 10, 16)
			if err != nil {
				return nil, 0, fmt.Errorf("error parsing TO1 port to use for TO2: %w", err)
			}
			proto := protocol.HTTPTransport
			if config.Server.UseTLS {
				proto = protocol.HTTPSTransport
			}
			autoTO0Addrs = append(autoTO0Addrs, protocol.RvTO2Addr{
				DNSAddress:        &to1Host,
				Port:              uint16(to1Port),
				TransportProtocol: proto,
			})
		}
	}
	return autoTO0Addrs, 0, nil
}

func encodePublicKey(keyType protocol.KeyType, keyEncoding protocol.KeyEncoding, pub crypto.PublicKey, chain []*x509.Certificate) (*protocol.PublicKey, error) {
	if pub == nil && len(chain) > 0 {
		pub = chain[0].PublicKey
	}
	if pub == nil {
		return nil, fmt.Errorf("no key to encode")
	}

	switch keyEncoding {
	case protocol.X509KeyEnc, protocol.CoseKeyEnc:
		// Intentionally panic if pub is not the correct key type
		switch keyType {
		case protocol.Secp256r1KeyType, protocol.Secp384r1KeyType:
			return protocol.NewPublicKey(keyType, pub.(*ecdsa.PublicKey), keyEncoding == protocol.CoseKeyEnc)
		case protocol.Rsa2048RestrKeyType, protocol.RsaPkcsKeyType, protocol.RsaPssKeyType:
			return protocol.NewPublicKey(keyType, pub.(*rsa.PublicKey), keyEncoding == protocol.CoseKeyEnc)
		default:
			return nil, fmt.Errorf("unsupported key type: %s", keyType)
		}
	case protocol.X5ChainKeyEnc:
		return protocol.NewPublicKey(keyType, chain, false)
	default:
		return nil, fmt.Errorf("unsupported key encoding: %s", keyEncoding)
	}
}

type moduleStateMachines struct {
	DB            *sqlite.DB
	DeviceStorage *DeviceStorageManager
	// current module state machine state for all sessions (indexed by token)
	states map[string]*moduleStateMachineState
}

type moduleStateMachineState struct {
	Name   string
	Impl   serviceinfo.OwnerModule
	Next   func() (string, serviceinfo.OwnerModule, bool)
	Stop   func()
	GUID   protocol.GUID
	Done   bool
	Device map[string]any
	Status *ownerStatus
}

func (s moduleStateMachines) Module(ctx context.Context) (string, serviceinfo.OwnerModule, error) {
	token, ok := s.DB.TokenFromContext(ctx)
	if !ok {
		return "", nil, fmt.Errorf("invalid context: no token")
	}
	module, ok := s.states[token]
	if !ok {
		return "", nil, fmt.Errorf("NextModule not called")
	}
	return module.Name, module.Impl, nil
}

func (s moduleStateMachines) NextModule(ctx context.Context) (bool, error) {
	token, ok := s.DB.TokenFromContext(ctx)
	if !ok {
		return false, fmt.Errorf("invalid context: no token")
	}
	module, ok := s.states[token]
	if !ok {
		// Create a new module state machine
		// Get GUID from session for device-specific config
		guid, err := s.DB.GUID(ctx)
		if err != nil {
			return false, fmt.Errorf("error getting GUID: %w", err)
		}

		devmod, modules, _, err := s.DB.Devmod(ctx)
		if err != nil {
			return false, fmt.Errorf("error getting devmod: %w", err)
		}
		next, stop := iter.Pull2(ownerModules(ctx, guid, s.DeviceStorage, modules))
		module = &moduleStateMachineState{
			Next: next,
			Stop: stop,
			GUID: guid,
			Device: map[string]any{
				"os": devmod.Os, "arch": devmod.Arch, "version": devmod.Version, "device": devmod.Device,
				"serial": string(devmod.Serial), "bin": devmod.Bin, "modules": modules,
			},
			Status: newOwnerStatus(config.DeviceConfigProvider, guid, modules),
		}
		s.states[token] = module
		module.Status.sessionStarted()
	}

	var valid bool
	module.Name, module.Impl, valid = module.Next()
	module.Impl = module.Status.wrap(module.Name, module.Impl)
	if !valid && !module.Done {
		module.Status.sessionModulesDone()
		// All owner service info modules finished. go-fdo emits TO2 events only on
		// the client side, so the server signals TO2 completion to the event sink here.
		module.Done = true
		guid := module.GUID
		eventWebhook.HandleEventWithDevice(ctx, fdo.Event{Type: fdo.EventTypeTO2Completed, Timestamp: time.Now(), GUID: &guid, ProtocolVersion: protocol.Version(config.FDOVersion)}, module.Device)
	}
	return valid, nil
}

func (s moduleStateMachines) CleanupModules(ctx context.Context) {
	token, ok := s.DB.TokenFromContext(ctx)
	if !ok {
		return
	}
	module, ok := s.states[token]
	if !ok {
		return
	}
	module.Stop()
	module.Status.close()
	delete(s.states, token)
}

// payloadModuleWanted reports whether to run fdo.payload for a device that advertises it: when
// there is something to send, or when a device config provider receives device logs and status
// reports. The latter covers report-only sessions with nothing to install, e.g. Windows setup
// reporting "install complete" from the installed system after the installer was withdrawn.
func payloadModuleWanted(c *FSIMConfig, providerURL string) bool {
	return c.PayloadFile != "" || len(c.PayloadFiles) > 0 || len(c.InlinePayloads) > 0 || providerURL != ""
}

func ownerModules(ctx context.Context, guid protocol.GUID, deviceStorage *DeviceStorageManager, modules []string) iter.Seq2[string, serviceinfo.OwnerModule] { //nolint:gocyclo
	return func(yield func(string, serviceinfo.OwnerModule) bool) {
		// Load device-specific configuration
		fsimConfig, err := deviceStorage.LoadDeviceConfig(ctx, guid)
		if err != nil {
			// Fall back to global config if device config fails to load
			log.Printf("Warning: Failed to load device config for %s, using global config: %v", hex.EncodeToString(guid[:]), err)
			fsimConfig = deviceStorage.configToFSIM(&config.FSIM)
		}

		// fdo.tpm-quote first: in enforce mode a failed attestation ends TO2
		// before any boot image, payload or credential is sent.
		if fsimConfig.TPMQuote != nil {
			report := func(m map[string]any) {
				if config.DeviceConfigProvider.URL == "" {
					return
				}
				go func() {
					if err := postProviderStatus(config.DeviceConfigProvider, guid, m); err != nil {
						log.Printf("[fdo.tpm-quote] attestation report not delivered: %v", err)
					}
				}()
			}
			if m := tpmQuoteOwnerModule(ctx, fsimConfig.TPMQuote, guid, modules, deviceStorage.Voucher, report); m != nil {
				if !yield(tpmquote.ModuleName, m) {
					return
				}
			}
		}

		if slices.Contains(modules, "fdo.download") {
			for _, name := range fsimConfig.Downloads {
				f, err := os.Open(filepath.Clean(name))
				if err != nil {
					log.Fatalf("error opening %q for download FSIM: %v", name, err)
				}
				defer func() { _ = f.Close() }()

				if !yield("fdo.download", &fsim.DownloadContents[*os.File]{
					Name:         name,
					Contents:     f,
					MustDownload: true,
				}) {
					return
				}
			}
		}

		if slices.Contains(modules, "fdo.upload") {
			for _, name := range fsimConfig.Uploads {
				if !yield("fdo.upload", &fsim.UploadRequest{
					Dir:  fsimConfig.UploadDir,
					Name: name,
				}) {
					return
				}
			}
		}

		if slices.Contains(modules, "fdo.wget") {
			for _, urlString := range fsimConfig.Wgets {
				url, err := url.Parse(urlString)
				if err != nil || url.Path == "" {
					continue
				}
				if !yield("fdo.wget", &fsim.WgetCommand{
					Name: path.Base(url.Path),
					URL:  url,
				}) {
					return
				}
			}
		}

		if slices.Contains(modules, "fdo.sysconfig") && len(fsimConfig.Sysconfig) > 0 {
			sysconfigOwner := &fsim.SysConfigOwner{}
			for _, param := range fsimConfig.Sysconfig {
				parts := strings.SplitN(param, "=", 2)
				if len(parts) != 2 {
					log.Fatalf("invalid sysconfig parameter %q: expected key=value format", param)
				}
				sysconfigOwner.AddParameter(parts[0], parts[1])
			}
			if !yield("fdo.sysconfig", sysconfigOwner) {
				return
			}
		}

		if slices.Contains(modules, "fdo.payload") && payloadModuleWanted(fsimConfig, config.DeviceConfigProvider.URL) {
			payloadOwner := &fsim.PayloadOwner{}
			if config.DeviceConfigProvider.URL != "" {
				payloadOwner.LogHandler = providerLogHandler{cfg: config.DeviceConfigProvider, guid: guid}
				payloadOwner.StatusHandler = providerStatusHandler{cfg: config.DeviceConfigProvider, guid: guid}
			}

			// Payloads supplied by the device config provider (e.g. SSH authorized keys)
			for _, p := range fsimConfig.InlinePayloads {
				payloadOwner.AddPayloadWithAck(p.MIME, p.Name, p.Data, nil)
				log.Printf("Payload: Added provider payload with RequireAck: type=%s, name=%s, %d bytes", p.MIME, p.Name, len(p.Data))
			}

			// Handle multi-file NAK testing mode (with RequireAck)
			if len(fsimConfig.PayloadFiles) > 0 {
				for _, payloadSpec := range fsimConfig.PayloadFiles {
					parts := strings.SplitN(payloadSpec, ":", 2)
					if len(parts) != 2 {
						log.Fatalf("invalid payload specification %q: expected type:file format", payloadSpec)
					}
					mimeType, filePath := parts[0], parts[1]
					data, err := readPayloadFile(filePath)
					if err != nil {
						log.Fatalf("error reading payload file %q: %v", filePath, err)
					}
					payloadOwner.AddPayloadWithAck(mimeType, filepath.Base(filePath), data, nil)
					if sum := cachedSHA256(filePath); sum != nil {
						payloadOwner.SetLastExpectedHash("sha256", sum)
					}
					log.Printf("Payload: Added payload with RequireAck: type=%s, file=%s", mimeType, filePath)
				}
			} else if fsimConfig.PayloadFile != "" {
				// Single file mode (no RequireAck)
				data, err := readPayloadFile(fsimConfig.PayloadFile)
				if err != nil {
					log.Fatalf("error reading payload file %q: %v", fsimConfig.PayloadFile, err)
				}
				payloadOwner.AddPayload(fsimConfig.PayloadMime, filepath.Base(fsimConfig.PayloadFile), data, nil)
			}

			if !yield("fdo.payload", payloadOwner) {
				return
			}
		}

		if slices.Contains(modules, "fdo.bmo") && (fsimConfig.BMOFile != "" || len(fsimConfig.BMOFiles) > 0) {
			bmoOwner := &fsim.BMOOwner{}

			// Load shared delivery-mode config (TLS CA, expected hash, meta signer)
			tlsCA, err := loadBMOTlsCA(fsimConfig.BMOTlsCA)
			if err != nil {
				log.Fatalf("BMO: %v", err)
			}
			if len(fsimConfig.BMOTlsCAPEM) > 0 {
				tlsCA = fsimConfig.BMOTlsCAPEM
			}
			expectedHash, err := loadBMOExpectedHash(fsimConfig.BMOExpectedHash)
			if err != nil {
				log.Fatalf("BMO: %v", err)
			}
			metaSigner, err := loadBMOMetaSigner(fsimConfig.BMOMetaSigner)
			if err != nil {
				log.Fatalf("BMO: %v", err)
			}
			if len(fsimConfig.BMOMetaSignerPEM) > 0 {
				metaSigner = fsimConfig.BMOMetaSignerPEM
			}

			// Handle multi-file mode (with RequireAck for inline, automatic for URL/meta)
			if len(fsimConfig.BMOFiles) > 0 {
				for _, bmoSpec := range fsimConfig.BMOFiles {
					parsed, err := parseBMOSpec(bmoSpec)
					if err != nil {
						log.Fatalf("BMO: %v", err)
					}

					switch parsed.Mode {
					case bmoModeInline:
						data, err := readPayloadFile(parsed.FilePath)
						if err != nil {
							log.Fatalf("error reading BMO file %q: %v", parsed.FilePath, err)
						}
						bmoOwner.AddImageWithAck(parsed.ImageType, filepath.Base(parsed.FilePath), data, nil)
						if sum := cachedSHA256(parsed.FilePath); sum != nil {
							bmoOwner.SetLastExpectedHash("sha256", sum)
						}
						log.Printf("BMO: Added inline image with RequireAck: type=%s, file=%s", parsed.ImageType, parsed.FilePath)

					case bmoModeURL:
						bmoOwner.AddImageURL(parsed.ImageType, parsed.URL, expectedHash, tlsCA)
						log.Printf("BMO: Added URL image: type=%s, url=%s", parsed.ImageType, parsed.URL)

					case bmoModeMetaURL:
						bmoOwner.AddImageMetaURL(parsed.URL, metaSigner, tlsCA)
						log.Printf("BMO: Added meta-URL image: url=%s", parsed.URL)
					}
				}
			} else {
				// Single file mode (no RequireAck)
				data, err := os.ReadFile(fsimConfig.BMOFile)
				if err != nil {
					log.Fatalf("error reading BMO file %q: %v", fsimConfig.BMOFile, err)
				}
				bmoOwner.AddImage(fsimConfig.BMOImageType, filepath.Base(fsimConfig.BMOFile), data, nil)
			}

			if !yield("fdo.bmo", bmoOwner) {
				return
			}
		}

		if slices.Contains(modules, "fdo.wifi") && fsimConfig.WiFiConfigFile != "" {
			wifiOwner, err := loadWiFiConfig(fsimConfig.WiFiConfigFile)
			if err != nil {
				log.Fatalf("error loading WiFi config from %q: %v", fsimConfig.WiFiConfigFile, err)
			}
			if !yield("fdo.wifi", wifiOwner) {
				return
			}
		}

		if slices.Contains(modules, "fdo.credentials") {
			var provisionedCreds []fsim.ProvisionedCredential
			for _, credSpec := range fsimConfig.Credentials {
				// Specs also come from the device config provider: a bad one is skipped, not fatal.
				cred, err := parseCredentialSpec(credSpec)
				if err != nil {
					log.Printf("[fdo.credentials] skipping credential: %v", err)
					continue
				}
				provisionedCreds = append(provisionedCreds, cred)
			}

			credentialsOwner := fsim.NewCredentialsOwner(provisionedCreds)

			// Add public key requests (Registered Credentials flow)
			for _, reqSpec := range fsimConfig.PubkeyRequests {
				parts := strings.SplitN(reqSpec, ":", 3)
				if len(parts) < 2 {
					log.Fatalf("invalid pubkey request specification %q: expected type:id[:endpoint_url] format", reqSpec)
				}
				credType, credID := parts[0], parts[1]
				var endpointURL string
				if len(parts) == 3 {
					endpointURL = parts[2]
				}
				// Convert SSH key type to integer
				var credTypeInt int
				switch credType {
				case "ssh-rsa":
					credTypeInt = fsim.CredentialTypeSSHPublicKey
				default:
					credTypeInt = fsim.CredentialTypeSSHPublicKey
				}
				credentialsOwner.PublicKeyRequests = append(credentialsOwner.PublicKeyRequests, fsim.PublicKeyRequest{
					CredentialID: credTypeInt,
					Metadata:     map[string]any{"credential_id": credID},
					EndpointURL:  endpointURL,
				})
			}

			// Add handler for receiving public keys from device
			credentialsOwner.OnPublicKeyReceived = func(credentialID string, credentialType int, publicKey []byte, metadata map[string]any) error {
				fmt.Printf("[fdo.credentials] Received public key registration:\n")
				fmt.Printf("  ID:   %s\n", credentialID)
				fmt.Printf("  Type: %d\n", credentialType)
				if metadata != nil {
					fmt.Printf("  Metadata: %v\n", metadata)
				}
				fmt.Printf("  Key:  %s (length: %d bytes)\n", string(publicKey), len(publicKey))
				eventWebhook.RecordCredential(guid, credentialID, credentialType, publicKey)
				return nil
			}

			// Add handler for enrollment requests (CSR signing, etc.)
			credentialsOwner.OnEnrollmentRequest = func(credentialID string, credentialType int, requestData []byte, metadata map[string]any) (responseData []byte, responseMetadata map[string]any, err error) {
				fmt.Printf("[fdo.credentials] SERVER received enrollment request: id=%s type=%d (%d bytes)\n", credentialID, credentialType, len(requestData))

				// Signing is delegated to the management service when a provider is configured.
				if config.DeviceConfigProvider.URL != "" {
					// ctx belongs to the TO2 message that created the modules and is canceled by now.
					return enrollViaProvider(context.Background(), config.DeviceConfigProvider, guid, credentialID, credentialType, requestData, metadata)
				}

				// For demo purposes, return a fake signed certificate + CA bundle
				fakeCert := fmt.Sprintf("-----BEGIN CERTIFICATE-----\nSigned certificate for %s\n-----END CERTIFICATE-----\n", credentialID)
				fakeCA := "-----BEGIN CERTIFICATE-----\nFake CA Certificate\n-----END CERTIFICATE-----\n"
				responseData = []byte(fakeCert + fakeCA)

				fmt.Printf("[fdo.credentials] SERVER sending signed cert + CA:\n")
				fmt.Printf("  Cert: %d bytes\n", len(fakeCert))
				fmt.Printf("  CA:   %d bytes\n", len(fakeCA))

				responseMeta := map[string]any{
					"cert_format":        "pem",
					"ca_bundle_included": true,
				}
				return responseData, responseMeta, nil
			}
			if !yield("fdo.credentials", credentialsOwner) {
				return
			}
		}

		if slices.Contains(modules, "fdo.command") {
			if !yield("fdo.command", &fsim.RunCommand{
				Command: "date",
				Args:    []string{"+%s"},
				Stdout:  os.Stdout,
				Stderr:  os.Stderr,
			}) {
				return
			}
		}
	}
}
