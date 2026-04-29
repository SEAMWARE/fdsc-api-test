#!/bin/bash

# --- Configuration: Flags and Parameters ---

# Default values for required parameters
HOST=""
VERIFIABLE_CREDENTIAL=""
SCOPE=""
KEY_PATH=""
HOLDER_DID=""
DEBUG=false

# Function to display usage instructions
usage() {
  echo "Usage: $0 --host <URL> --vc <VC_JWT> --scope <scope> --key-path <path/to/private_key.pem> --did <holder_did> [--debug]"
  echo
  echo "  --host      Base URL of the OpenID Provider (e.g., https://issuer.example.com)"
  echo "  --vc        The Verifiable Credential (VC) in JWT format"
  echo "  --scope     The scope required for the access token"
  echo "  --key-path  Path to the private key file (e.g., private_key.pem) for signing the VP"
  echo "  --did       The Holder's Decentralized Identifier (DID) (e.g., did:web:example.com:did)"
  echo "  --debug     Enables printing of intermediate values (tokens, JWTs) for debugging"
  exit 1
}

# Parsing command line arguments
while [[ "$#" -gt 0 ]]; do
    case "$1" in
        --host)
            HOST="$2"
            shift
            ;;
        --vc)
            VERIFIABLE_CREDENTIAL="$2"
            shift
            ;;
        --scope)
            SCOPE="$2"
            shift
            ;;
        --key-path)
            KEY_PATH="$2"
            shift
            ;;
        --did)
            HOLDER_DID="$2"
            shift
            ;;
        --debug)
            DEBUG=true
            ;;
        -h|--help)
            usage
            ;;
        *)
            echo "Error: Unknown parameter: $1" >&2
            usage
            ;;
    esac
    shift
done

# Validation of required parameters
if [ -z "$HOST" ] || [ -z "$VERIFIABLE_CREDENTIAL" ] || [ -z "$SCOPE" ] || [ -z "$KEY_PATH" ] || [ -z "$HOLDER_DID" ]; then
    echo "Error: One or more required parameters are missing." >&2
    usage
fi

# Validation of key file existence
if [ ! -f "$KEY_PATH" ]; then
    echo "Error: Private key file not found at: $KEY_PATH" >&2
    exit 1
fi

# Logging function (active only when DEBUG is true)
log() {
    if [ "$DEBUG" = true ]; then
        echo "$1"
    fi
}

# Base64url encode function (consistent across systems)
base64url_encode() {
  openssl base64 -A | tr '+/' '-_' | tr -d '='
}

# --- VP Submission Flow ---

## 1. Discover Token Endpoint
log "--- Step 1: Discovering Token Endpoint ---"

token_endpoint=$(curl -s -X GET "$HOST/.well-known/openid-configuration" | jq -r '.token_endpoint')

if [ -z "$token_endpoint" ] || [ "$token_endpoint" == "null" ]; then
    echo "Error: Failed to discover token_endpoint from OpenID configuration." >&2
    exit 1
fi

log "Token Endpoint: ${token_endpoint}"

## 2. Define Verifiable Presentation (VP) Payload
log "--- Step 2: Defining Verifiable Presentation Payload ---"

# Construct the VP object (contains the VC provided as an argument)
verifiable_presentation="{
  \"@context\": [\"https://www.w3.org/2018/credentials/v1\"],
  \"type\": [\"VerifiablePresentation\"],
  \"verifiableCredential\": [
      \"$VERIFIABLE_CREDENTIAL\"
  ],
  \"holder\": \"${HOLDER_DID}\"
}"

log "Holder DID: ${HOLDER_DID}"
log "Verifiable Presentation JSON (VP): ${verifiable_presentation}"


## 3. Construct and Sign the VP-JWT

# Define header (ES256 algorithm, type JWT, key ID matching holder DID)
header="{\"alg\":\"ES256\", \"typ\":\"JWT\", \"kid\":\"${HOLDER_DID}\"}"

# Define payload (iss and sub are the holder DID, vp contains the VP object)
payload="{\"iss\": \"${HOLDER_DID}\", \"sub\": \"${HOLDER_DID}\", \"vp\": ${verifiable_presentation}}"

# --- Encoding and Signing ---

# Encode header
header_b64=$(printf "%s" "$header" | base64url_encode)

# Encode payload
payload_b64=$(printf "%s" "$payload" | base64url_encode)

# Create signature input (header.payload)
signing_input="${header_b64}.${payload_b64}"

log "Signing Input: ${signing_input}"

# Sign the input using the ES256 private key specified by KEY_PATH
signature_b64=$(printf "%s" "$signing_input" \
  | openssl dgst -sha256 -binary -sign "$KEY_PATH" \
  | base64url_encode)

# Assemble the final JWT (header.payload.signature)
jwt="${signing_input}.${signature_b64}"

log "Final VP-JWT: $jwt"


## 4. Exchange VP-JWT for Access Token
log "--- Step 4: Exchanging VP-JWT for Access Token ---"

access_token=$(curl -s -X POST "$token_endpoint" \
      --header 'Content-Type: application/x-www-form-urlencoded' \
      --data grant_type=vp_token \
      --data vp_token="${jwt}" \
      --data scope="$SCOPE" | jq -r '.access_token')

if [ -z "$access_token" ] || [ "$access_token" == "null" ]; then
    echo "Error: Failed to obtain the Access Token." >&2
    exit 1
fi

log "Access Token obtained successfully."

# Output the final access token
echo "$access_token"