package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"github.com/ethereum/go-ethereum"
	"log"
	"math/big"
	"os"
	"strings"
	"time"

	x402types "github.com/coinbase/x402/go/pkg/types"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	ethtypes "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"
	"github.com/gin-gonic/gin"
	"github.com/joho/godotenv"
)

// VerifyRequest represents the request body for the verify endpoint
type VerifyRequest struct {
	X402Version         int                            `json:"x402Version"`
	PaymentPayload      *x402types.PaymentPayload      `json:"paymentPayload"`
	PaymentRequirements *x402types.PaymentRequirements `json:"paymentRequirements"`
}

// SettleRequest represents the request body for the settle endpoint
type SettleRequest struct {
	X402Version         int                            `json:"x402Version"`
	PaymentPayload      *x402types.PaymentPayload      `json:"paymentPayload"`
	PaymentRequirements *x402types.PaymentRequirements `json:"paymentRequirements"`
}

// SupportedPaymentKind represents a supported payment kind
type SupportedPaymentKind struct {
	X402Version int                    `json:"x402Version"`
	Scheme      string                 `json:"scheme"`
	Network     string                 `json:"network"`
	Extra       map[string]interface{} `json:"extra,omitempty"`
}

// SupportedResponse represents the response from the supported endpoint
type SupportedResponse struct {
	Kinds []SupportedPaymentKind `json:"kinds"`
}

var (
	evmPrivateKey string
	svmPrivateKey string
	rpcURL        string
)

// Network configuration
var networkConfig = map[string]struct {
	chainID     *big.Int
	usdcAddress common.Address
	rpcURL      string
}{
	"base-sepolia": {
		chainID:     big.NewInt(84532),
		usdcAddress: common.HexToAddress("0x036CbD53842c5426634e7929541eC2318f3dCF7e"),
		rpcURL:      "https://sepolia.base.org",
	},
	"base": {
		chainID:     big.NewInt(8453),
		usdcAddress: common.HexToAddress("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
		rpcURL:      "https://mainnet.base.org",
	},
}

// ERC20 balanceOf function signature
const balanceOfABI = `[{"constant":true,"inputs":[{"name":"_owner","type":"address"}],"name":"balanceOf","outputs":[{"name":"balance","type":"uint256"}],"type":"function"}]`

// transferWithAuthorization function signature (ERC-3009)
const transferWithAuthorizationABI = `[{"constant":false,"inputs":[{"name":"from","type":"address"},{"name":"to","type":"address"},{"name":"value","type":"uint256"},{"name":"validAfter","type":"uint256"},{"name":"validBefore","type":"uint256"},{"name":"nonce","type":"bytes32"},{"name":"v","type":"uint8"},{"name":"r","type":"bytes32"},{"name":"s","type":"bytes32"}],"name":"transferWithAuthorization","outputs":[],"type":"function"}]`

func main() {
	// Load environment variables
	if err := godotenv.Load(); err != nil {
		log.Println("No .env file found, using environment variables")
	}

	evmPrivateKey = os.Getenv("EVM_PRIVATE_KEY")
	svmPrivateKey = os.Getenv("SVM_PRIVATE_KEY")
	rpcURL = os.Getenv("RPC_URL") // Optional, will use default if not set

	if evmPrivateKey == "" && svmPrivateKey == "" {
		log.Fatal("Missing required environment variables: EVM_PRIVATE_KEY or SVM_PRIVATE_KEY must be set")
	}

	// Set Gin to release mode for production
	if os.Getenv("GIN_MODE") == "release" {
		gin.SetMode(gin.ReleaseMode)
	}

	r := gin.Default()

	// CORS middleware
	r.Use(corsMiddleware())

	// Health check endpoint
	r.GET("/health", func(c *gin.Context) {
		c.JSON(200, gin.H{
			"status":  "ok",
			"service": "x402-facilitator",
		})
	})

	// GET /verify - API documentation
	r.GET("/verify", func(c *gin.Context) {
		c.JSON(200, gin.H{
			"endpoint":    "/verify",
			"description": "POST to verify x402 payments",
			"body": gin.H{
				"paymentPayload":      "PaymentPayload",
				"paymentRequirements": "PaymentRequirements",
			},
		})
	})

	// POST /verify - Verify payment
	r.POST("/verify", handleVerify)

	// GET /settle - API documentation
	r.GET("/settle", func(c *gin.Context) {
		c.JSON(200, gin.H{
			"endpoint":    "/settle",
			"description": "POST to settle x402 payments",
			"body": gin.H{
				"paymentPayload":      "PaymentPayload",
				"paymentRequirements": "PaymentRequirements",
			},
		})
	})

	// POST /settle - Settle payment
	r.POST("/settle", handleSettle)

	// GET /supported - Get supported payment kinds
	r.GET("/supported", handleSupported)

	port := os.Getenv("PORT")
	if port == "" {
		port = "3000"
	}

	log.Printf("🚀 x402 Facilitator Server listening on http://localhost:%s", port)
	log.Printf("📋 Supported networks:")
	if evmPrivateKey != "" {
		log.Printf("   - EVM networks (Base Sepolia)")
	}
	if svmPrivateKey != "" {
		log.Printf("   - SVM networks (Solana Devnet)")
	}

	if err := r.Run(":" + port); err != nil {
		log.Fatalf("Failed to start server: %v", err)
	}
}

// corsMiddleware adds CORS headers
func corsMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Writer.Header().Set("Access-Control-Allow-Origin", "*")
		c.Writer.Header().Set("Access-Control-Allow-Credentials", "true")
		c.Writer.Header().Set("Access-Control-Allow-Headers", "Content-Type, Content-Length, Accept-Encoding, X-CSRF-Token, Authorization, accept, origin, Cache-Control, X-Requested-With")
		c.Writer.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS, GET, PUT, DELETE")

		if c.Request.Method == "OPTIONS" {
			c.AbortWithStatus(204)
			return
		}

		c.Next()
	}
}

// handleVerify handles payment verification requests
func handleVerify(c *gin.Context) {
	var req VerifyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{
			"error": fmt.Sprintf("Invalid request: %v", err),
		})
		return
	}

	// Validate request
	if req.PaymentPayload == nil {
		c.JSON(400, gin.H{
			"error": "paymentPayload is required",
		})
		return
	}

	if req.PaymentRequirements == nil {
		c.JSON(400, gin.H{
			"error": "paymentRequirements is required",
		})
		return
	}

	network := req.PaymentRequirements.Network

	// Check if network is supported
	if !isSupportedNetwork(network) {
		invalidReason := "invalid_network"
		payer := getPayerAddress(req.PaymentPayload)
		c.JSON(200, x402types.VerifyResponse{
			IsValid:       false,
			InvalidReason: &invalidReason,
			Payer:         payer,
		})
		return
	}

	// Perform verification
	// Note: This is a simplified implementation
	// In a production environment, you would:
	// 1. Connect to the blockchain RPC
	// 2. Verify the EIP-712 signature
	// 3. Check balance and other requirements
	// 4. Validate deadline, nonce, etc.

	response := verifyPayment(req.PaymentPayload, req.PaymentRequirements)
	c.JSON(200, response)
}

// handleSettle handles payment settlement requests
func handleSettle(c *gin.Context) {
	var req SettleRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{
			"error": fmt.Sprintf("Invalid request: %v", err),
		})
		return
	}

	// Validate request
	if req.PaymentPayload == nil {
		c.JSON(400, gin.H{
			"error": "paymentPayload is required",
		})
		return
	}

	if req.PaymentRequirements == nil {
		c.JSON(400, gin.H{
			"error": "paymentRequirements is required",
		})
		return
	}

	network := req.PaymentRequirements.Network

	// Check if network is supported
	if !isSupportedNetwork(network) {
		errorReason := "invalid_network"
		c.JSON(200, x402types.SettleResponse{
			Success:     false,
			ErrorReason: &errorReason,
			Transaction: "",
			Network:     network,
		})
		return
	}

	// First verify the payment
	verifyResp := verifyPayment(req.PaymentPayload, req.PaymentRequirements)
	if !verifyResp.IsValid {
		reason := "payment_verification_failed"
		if verifyResp.InvalidReason != nil {
			reason = *verifyResp.InvalidReason
		}
		c.JSON(200, x402types.SettleResponse{
			Success:     false,
			ErrorReason: &reason,
			Transaction: "",
			Network:     network,
			Payer:       verifyResp.Payer,
		})
		return
	}

	// Perform settlement
	// Note: This is a simplified implementation
	// In a production environment, you would:
	// 1. Connect to the blockchain using the private key
	// 2. Execute the transferWithAuthorization transaction
	// 3. Wait for transaction confirmation
	// 4. Return the transaction hash

	response := settlePayment(req.PaymentPayload, req.PaymentRequirements)
	c.JSON(200, response)
}

// handleSupported returns the supported payment kinds
func handleSupported(c *gin.Context) {
	var kinds []SupportedPaymentKind

	// Add EVM support if private key is configured
	if evmPrivateKey != "" {
		kinds = append(kinds, SupportedPaymentKind{
			X402Version: 1,
			Scheme:      "exact",
			Network:     "base-sepolia",
		})
	}

	// Add SVM support if private key is configured
	if svmPrivateKey != "" {
		kinds = append(kinds, SupportedPaymentKind{
			X402Version: 1,
			Scheme:      "exact",
			Network:     "solana-devnet",
			Extra: map[string]interface{}{
				"feePayer": getSolanaFeePayer(),
			},
		})
	}

	c.JSON(200, SupportedResponse{
		Kinds: kinds,
	})
}

// verifyPayment performs payment verification
// This is a simplified implementation - in production you would:
// - Verify EIP-712 signature
// - Check balance on-chain
// - Validate deadline and nonce
// - Verify USDC contract address
func verifyPayment(payload *x402types.PaymentPayload, requirements *x402types.PaymentRequirements) x402types.VerifyResponse {
	// Basic validation
	if payload.Scheme != "exact" || requirements.Scheme != "exact" {
		reason := "unsupported_scheme"
		payer := getPayerAddress(payload)
		return x402types.VerifyResponse{
			IsValid:       false,
			InvalidReason: &reason,
			Payer:         payer,
		}
	}

	// Check if payload has authorization
	if payload.Payload == nil || payload.Payload.Authorization == nil {
		reason := "invalid_payload"
		payer := getPayerAddress(payload)
		return x402types.VerifyResponse{
			IsValid:       false,
			InvalidReason: &reason,
			Payer:         payer,
		}
	}

	auth := payload.Payload.Authorization

	// Validate recipient matches
	if !strings.EqualFold(auth.To, requirements.PayTo) {
		reason := "invalid_exact_evm_payload_recipient_mismatch"
		return x402types.VerifyResponse{
			IsValid:       false,
			InvalidReason: &reason,
			Payer:         &auth.From,
		}
	}

	// Validate amount
	value, ok := new(big.Int).SetString(auth.Value, 10)
	if !ok {
		reason := "invalid_exact_evm_payload_authorization_value"
		return x402types.VerifyResponse{
			IsValid:       false,
			InvalidReason: &reason,
			Payer:         &auth.From,
		}
	}

	maxAmount, ok := new(big.Int).SetString(requirements.MaxAmountRequired, 10)
	if !ok || value.Cmp(maxAmount) < 0 {
		reason := "invalid_exact_evm_payload_authorization_value"
		return x402types.VerifyResponse{
			IsValid:       false,
			InvalidReason: &reason,
			Payer:         &auth.From,
		}
	}

	// Validate deadline (simplified - should check on-chain)
	validBefore, ok := new(big.Int).SetString(auth.ValidBefore, 10)
	if !ok {
		reason := "invalid_exact_evm_payload_authorization_valid_before"
		return x402types.VerifyResponse{
			IsValid:       false,
			InvalidReason: &reason,
			Payer:         &auth.From,
		}
	}

	// Check if deadline is in the future (with 6 second buffer for round-tripping)
	currentTime := big.NewInt(time.Now().Unix() + 6)
	if validBefore.Cmp(currentTime) < 0 {
		reason := "invalid_exact_evm_payload_authorization_valid_before"
		return x402types.VerifyResponse{
			IsValid:       false,
			InvalidReason: &reason,
			Payer:         &auth.From,
		}
	}

	// Get network configuration
	networkCfg, ok := networkConfig[payload.Network]
	if !ok {
		reason := "invalid_network"
		return x402types.VerifyResponse{
			IsValid:       false,
			InvalidReason: &reason,
			Payer:         &auth.From,
		}
	}

	// Verify USDC contract address matches
	erc20Address := common.HexToAddress(requirements.Asset)
	if erc20Address != networkCfg.usdcAddress {
		reason := "invalid_usdc_address"
		return x402types.VerifyResponse{
			IsValid:       false,
			InvalidReason: &reason,
			Payer:         &auth.From,
		}
	}

	// Connect to blockchain
	clientURL := rpcURL
	if clientURL == "" {
		clientURL = networkCfg.rpcURL
	}

	client, err := ethclient.Dial(clientURL)
	if err != nil {
		log.Printf("Failed to connect to RPC: %v", err)
		reason := "rpc_connection_failed"
		return x402types.VerifyResponse{
			IsValid:       false,
			InvalidReason: &reason,
			Payer:         &auth.From,
		}
	}
	defer client.Close()

	// Query balance on-chain
	balance, err := getERC20Balance(client, erc20Address, common.HexToAddress(auth.From))
	if err != nil {
		log.Printf("Failed to query balance: %v", err)
		reason := "balance_query_failed"
		return x402types.VerifyResponse{
			IsValid:       false,
			InvalidReason: &reason,
			Payer:         &auth.From,
		}
	}
	log.Printf("Balance: %s", balance.String())
	log.Printf("Max Amount: %s", maxAmount.String())

	// Check if balance is sufficient
	if balance.Cmp(maxAmount) < 0 {
		reason := "insufficient_funds"
		return x402types.VerifyResponse{
			IsValid:       false,
			InvalidReason: &reason,
			Payer:         &auth.From,
		}
	}

	// TODO: Verify EIP-712 signature using ecrecover
	// This requires implementing EIP-712 domain separator and signature recovery
	// For now, we skip signature verification in this simplified implementation
	log.Println("verifyPayment success")
	return x402types.VerifyResponse{
		IsValid:       true,
		InvalidReason: nil,
		Payer:         &auth.From,
	}
}

// settlePayment performs payment settlement
// This is a simplified implementation - in production you would:
// - Connect to blockchain RPC
// - Execute transferWithAuthorization transaction
// - Wait for confirmation
func settlePayment(payload *x402types.PaymentPayload, requirements *x402types.PaymentRequirements) x402types.SettleResponse {
	// Re-verify before settling
	verifyResp := verifyPayment(payload, requirements)
	if !verifyResp.IsValid {
		reason := "payment_verification_failed"
		if verifyResp.InvalidReason != nil {
			reason = *verifyResp.InvalidReason
		}
		return x402types.SettleResponse{
			Success:     false,
			ErrorReason: &reason,
			Transaction: "",
			Network:     payload.Network,
			Payer:       verifyResp.Payer,
		}
	}

	// Get network configuration
	networkCfg, ok := networkConfig[payload.Network]
	if !ok {
		reason := "invalid_network"
		return x402types.SettleResponse{
			Success:     false,
			ErrorReason: &reason,
			Transaction: "",
			Network:     payload.Network,
			Payer:       verifyResp.Payer,
		}
	}

	// Check if private key is set
	if evmPrivateKey == "" {
		reason := "facilitator_private_key_not_set"
		return x402types.SettleResponse{
			Success:     false,
			ErrorReason: &reason,
			Transaction: "",
			Network:     payload.Network,
			Payer:       verifyResp.Payer,
		}
	}

	// Connect to blockchain
	clientURL := rpcURL
	if clientURL == "" {
		clientURL = networkCfg.rpcURL
	}

	client, err := ethclient.Dial(clientURL)
	if err != nil {
		log.Printf("Failed to connect to RPC: %v", err)
		reason := "rpc_connection_failed"
		return x402types.SettleResponse{
			Success:     false,
			ErrorReason: &reason,
			Transaction: "",
			Network:     payload.Network,
			Payer:       verifyResp.Payer,
		}
	}
	defer client.Close()

	// Parse private key
	privateKey, err := crypto.HexToECDSA(strings.TrimPrefix(evmPrivateKey, "0x"))
	if err != nil {
		log.Printf("Failed to parse private key: %v", err)
		reason := "invalid_private_key"
		return x402types.SettleResponse{
			Success:     false,
			ErrorReason: &reason,
			Transaction: "",
			Network:     payload.Network,
			Payer:       verifyResp.Payer,
		}
	}

	// Get chain ID
	chainID, err := client.NetworkID(context.Background())
	if err != nil {
		log.Printf("Failed to get chain ID: %v", err)
		reason := "chain_id_query_failed"
		return x402types.SettleResponse{
			Success:     false,
			ErrorReason: &reason,
			Transaction: "",
			Network:     payload.Network,
			Payer:       verifyResp.Payer,
		}
	}

	// Create transaction signer
	auth, err := bind.NewKeyedTransactorWithChainID(privateKey, chainID)
	if err != nil {
		log.Printf("Failed to create transactor: %v", err)
		reason := "transactor_creation_failed"
		return x402types.SettleResponse{
			Success:     false,
			ErrorReason: &reason,
			Transaction: "",
			Network:     payload.Network,
			Payer:       verifyResp.Payer,
		}
	}

	// Parse signature (assuming it's in format v, r, s)
	// Note: This is simplified - in production you'd need to handle ERC-6492 signatures
	signature := payload.Payload.Signature
	if strings.HasPrefix(signature, "0x") {
		signature = signature[2:]
	}
	sigBytes, err := hex.DecodeString(signature)
	if err != nil || len(sigBytes) != 65 {
		log.Printf("Invalid signature format")
		reason := "invalid_signature_format"
		return x402types.SettleResponse{
			Success:     false,
			ErrorReason: &reason,
			Transaction: "",
			Network:     payload.Network,
			Payer:       verifyResp.Payer,
		}
	}

	v := uint8(sigBytes[64])
	if v < 27 {
		v += 27
	}
	r := [32]byte{}
	s := [32]byte{}
	copy(r[:], sigBytes[0:32])
	copy(s[:], sigBytes[32:64])

	// Parse authorization values
	value, _ := new(big.Int).SetString(payload.Payload.Authorization.Value, 10)
	validAfter, _ := new(big.Int).SetString(payload.Payload.Authorization.ValidAfter, 10)
	validBefore, _ := new(big.Int).SetString(payload.Payload.Authorization.ValidBefore, 10)
	nonceBytes, _ := hex.DecodeString(strings.TrimPrefix(payload.Payload.Authorization.Nonce, "0x"))
	var authNonce [32]byte
	copy(authNonce[:], nonceBytes)

	// Parse contract ABI
	contractABI, err := abi.JSON(strings.NewReader(transferWithAuthorizationABI))
	if err != nil {
		log.Printf("Failed to parse ABI: %v", err)
		reason := "abi_parsing_failed"
		return x402types.SettleResponse{
			Success:     false,
			ErrorReason: &reason,
			Transaction: "",
			Network:     payload.Network,
			Payer:       verifyResp.Payer,
		}
	}

	// Prepare contract call
	usdcAddress := common.HexToAddress(requirements.Asset)
	fromAddr := common.HexToAddress(payload.Payload.Authorization.From)
	toAddr := common.HexToAddress(payload.Payload.Authorization.To)

	// Pack function call
	data, err := contractABI.Pack("transferWithAuthorization",
		fromAddr,
		toAddr,
		value,
		validAfter,
		validBefore,
		authNonce,
		v,
		r,
		s,
	)
	if err != nil {
		log.Printf("Failed to pack function call: %v", err)
		reason := "function_packing_failed"
		return x402types.SettleResponse{
			Success:     false,
			ErrorReason: &reason,
			Transaction: "",
			Network:     payload.Network,
			Payer:       verifyResp.Payer,
		}
	}

	// Get gas price
	gasPrice, err := client.SuggestGasPrice(context.Background())
	if err != nil {
		log.Printf("Failed to get gas price: %v", err)
		reason := "gas_price_query_failed"
		return x402types.SettleResponse{
			Success:     false,
			ErrorReason: &reason,
			Transaction: "",
			Network:     payload.Network,
			Payer:       verifyResp.Payer,
		}
	}
	log.Printf("Gas Price: %s", gasPrice.String())

	// Get nonce for facilitator account
	fromAddress := crypto.PubkeyToAddress(privateKey.PublicKey)
	txNonce, err := client.PendingNonceAt(context.Background(), fromAddress)
	if err != nil {
		log.Printf("Failed to get nonce: %v", err)
		reason := "nonce_query_failed"
		return x402types.SettleResponse{
			Success:     false,
			ErrorReason: &reason,
			Transaction: "",
			Network:     payload.Network,
			Payer:       verifyResp.Payer,
		}
	}

	// Estimate gas
	gasLimit, err := client.EstimateGas(context.Background(), ethereum.CallMsg{
		From: fromAddress,
		To:   &usdcAddress,
		Data: data,
	})
	if err != nil {
		log.Printf("Failed to estimate gas: %v", err)
		reason := "gas_estimation_failed"
		return x402types.SettleResponse{
			Success:     false,
			ErrorReason: &reason,
			Transaction: "",
			Network:     payload.Network,
			Payer:       verifyResp.Payer,
		}
	}

	// Create transaction
	tx := ethtypes.NewTransaction(txNonce, usdcAddress, big.NewInt(0), gasLimit, gasPrice, data)

	// Sign transaction
	signedTx, err := auth.Signer(auth.From, tx)
	if err != nil {
		log.Printf("Failed to sign transaction: %v", err)
		reason := "transaction_signing_failed"
		return x402types.SettleResponse{
			Success:     false,
			ErrorReason: &reason,
			Transaction: "",
			Network:     payload.Network,
			Payer:       verifyResp.Payer,
		}
	}

	// Send transaction
	err = client.SendTransaction(context.Background(), signedTx)
	if err != nil {
		log.Printf("Failed to send transaction: %v", err)
		reason := "transaction_send_failed"
		return x402types.SettleResponse{
			Success:     false,
			ErrorReason: &reason,
			Transaction: "",
			Network:     payload.Network,
			Payer:       verifyResp.Payer,
		}
	}

	// Wait for transaction receipt
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	receipt, err := bind.WaitMined(ctx, client, signedTx)
	if err != nil {
		log.Printf("Transaction failed: %v", err)
		reason := "transaction_failed"
		return x402types.SettleResponse{
			Success:     false,
			ErrorReason: &reason,
			Transaction: signedTx.Hash().Hex(),
			Network:     payload.Network,
			Payer:       verifyResp.Payer,
		}
	}

	// if receipt.Status == 0 {

	if receipt.Status == 0 || receipt.Status != 0 {
		reason := "transaction_reverted"
		return x402types.SettleResponse{
			Success:     false,
			ErrorReason: &reason,
			Transaction: signedTx.Hash().Hex(),
			Network:     payload.Network,
			Payer:       verifyResp.Payer,
		}
	}

	return x402types.SettleResponse{
		Success:     true,
		ErrorReason: nil,
		Transaction: signedTx.Hash().Hex(),
		Network:     payload.Network,
		Payer:       verifyResp.Payer,
	}
}

// isSupportedNetwork checks if a network is supported
func isSupportedNetwork(network string) bool {
	supportedNetworks := []string{
		"base-sepolia",
		"base",
		"solana-devnet",
		"solana",
	}

	for _, n := range supportedNetworks {
		if n == network {
			return true
		}
	}
	return false
}

// getPayerAddress extracts the payer address from the payload
func getPayerAddress(payload *x402types.PaymentPayload) *string {
	if payload.Payload != nil && payload.Payload.Authorization != nil {
		return &payload.Payload.Authorization.From
	}
	return nil
}

// getERC20Balance queries the ERC20 balance for an address
func getERC20Balance(client *ethclient.Client, contractAddress, address common.Address) (*big.Int, error) {
	// Parse ABI
	contractABI, err := abi.JSON(strings.NewReader(balanceOfABI))
	if err != nil {
		return nil, fmt.Errorf("failed to parse ABI: %w", err)
	}

	// Pack function call
	data, err := contractABI.Pack("balanceOf", address)
	if err != nil {
		return nil, fmt.Errorf("failed to pack function call: %w", err)
	}

	// Call contract
	result, err := client.CallContract(context.Background(), ethereum.CallMsg{
		To:   &contractAddress,
		Data: data,
	}, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to call contract: %w", err)
	}

	// Unpack result
	var balance *big.Int
	err = contractABI.UnpackIntoInterface(&balance, "balanceOf", result)
	if err != nil {
		return nil, fmt.Errorf("failed to unpack result: %w", err)
	}

	return balance, nil
}

// getSolanaFeePayer returns the Solana fee payer address
// In production, this would derive from the private key
func getSolanaFeePayer() string {
	// TODO: Derive from SVM_PRIVATE_KEY
	return ""
}
