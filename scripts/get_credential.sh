#!/bin/bash

# --- Configuration: Flags and Parameters ---

# Default values for required parameters
HOST=""
CREDENTIAL_ID=""
USERNAME=""
REALM=""
CREDENTIAL_FORMAT=""
# PASSWORD is intentionally left empty and will be requested via stdin
PASSWORD="" 
DEBUG=false

# Function to display usage instructions
usage() {
  echo "Usage: $0 --host <URL> --credential <ID> --user <username> --realm <realm> --format <format> [--debug]"
  echo
  echo "  --host      Base URL of Keycloak (e.g., http://localhost:8080)"
  echo "  --credential Credential configuration ID"
  echo "  --user      Username for authentication"
  echo "  --realm     Keycloak realm name"
  echo "  --format    Credential format (e.g., 'vc+sd-jwt' or 'jwt_vc')"
  echo "  --debug     Enables printing of tokens and URIs for debugging"
  exit 1
}

# Parsing command line arguments using while/case loop
while [[ "$#" -gt 0 ]]; do
    case "$1" in
        --host)
            HOST="$2"
            shift
            ;;
        --credential)
            CREDENTIAL_ID="$2"
            shift
            ;;
        --user)
            USERNAME="$2"
            shift
            ;;
        --realm)
            REALM="$2"
            shift
            ;;
        --format)
            CREDENTIAL_FORMAT="$2"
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

# --- Password Input via Stdin (SILENT) ---
# Reads input securely without echoing the prompt or the characters to the terminal.
read -s PASSWORD

# Validation of required parameters (including password check)
if [ -z "$HOST" ] || [ -z "$CREDENTIAL_ID" ] || [ -z "$USERNAME" ] || [ -z "$REALM" ] || [ -z "$CREDENTIAL_FORMAT" ] || [ -z "$PASSWORD" ]; then
    echo "Error: One or more required parameters (Host, Credential ID, User, Realm, Format, or Password) are missing." >&2
    exit 1
fi

# Logging function (active only when DEBUG is true)
log() {
    if [ "$DEBUG" = true ]; then
        echo "$1"
    fi
}

# --- Credential Retrieval Flow ---

## 1. Obtain Authentication Access Token (User/Password)
log "--- Step 1: Obtaining User Access Token ---"

access_token=$(curl -s -X POST "$HOST/realms/$REALM/protocol/openid-connect/token" \
  --header 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode grant_type=password \
  --data-urlencode client_id=account-console \
  --data-urlencode username="$USERNAME" \
  --data-urlencode password="$PASSWORD" | jq -r '.access_token')

# Clear password variable immediately after use for enhanced security
PASSWORD=""

if [ -z "$access_token" ]; then
    echo "Error: Failed to obtain the Access Token. Check credentials or host URL." >&2
    exit 1
fi

log "User Access Token: ${access_token}"

## 2. Obtain Credential Offer URI and Nonce/Issuer (OID4VC)
log "--- Step 2: Obtaining Offer URI and Nonce ---"

offer_response=$(curl -s -X GET "$HOST/realms/$REALM/protocol/oid4vc/credential-offer-uri?credential_configuration_id=$CREDENTIAL_ID" \
  --header "Authorization: Bearer ${access_token}" \
  --header 'Accept: application/json')

# Combine issuer and nonce to form the full offer URI for the next step
offer_uri=$(echo "$offer_response" | jq -r '"\(.issuer)\(.nonce)"')

if [ "$offer_uri" == "null" ] || [ -z "$offer_uri" ]; then
    echo "Error: Failed to obtain the Offer URI. Check the credential ID or permissions." >&2
    log "Offer URI Response: ${offer_response}"
    exit 1
fi

log "Combined Offer URI: ${offer_uri}"

## 3. Obtain Pre-Authorized Code
log "--- Step 3: Obtaining Pre-Authorized Code ---"

pre_auth_response=$(curl -s -X GET "$offer_uri" \
  --header "Authorization: Bearer ${access_token}" \
  --header 'Accept: application/json')

pre_authorized_code=$(echo "$pre_auth_response" | jq -r '.grants."urn:ietf:params:oauth:grant-type:pre-authorized_code"."pre-authorized_code"')

if [ "$pre_authorized_code" == "null" ] || [ -z "$pre_authorized_code" ]; then
    echo "Error: Failed to obtain the Pre-Authorized Code." >&2
    log "Pre-Auth Code Response: ${pre_auth_response}"
    exit 1
fi

log "Pre-Authorized Code: ${pre_authorized_code}"

## 4. Exchange Pre-Authorized Code for Credential Access Token
log "--- Step 4: Obtaining Credential Access Token ---"

credential_access_token=$(curl -s -X POST "$HOST/realms/$REALM/protocol/openid-connect/token" \
  --header 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode grant_type=urn:ietf:params:oauth:grant-type:pre-authorized_code \
  --data-urlencode pre-authorized_code="${pre_authorized_code}" \
  --data-urlencode client_id=account-console | jq -r '.access_token')

if [ -z "$credential_access_token" ]; then
    echo "Error: Failed to obtain the Credential Access Token." >&2
    exit 1
fi

log "Credential Access Token: ${credential_access_token}"

## 5. Obtain the Credential (VC)
log "--- Step 5: Obtaining the Final Credential (VC) ---"

# Construct the data payload using the configurable format
CREDENTIAL_DATA="{\"credential_identifier\":\"$CREDENTIAL_ID\", \"format\":\"$CREDENTIAL_FORMAT\"}"

# Store the final credential response in a variable
curl -s -X POST "$HOST/realms/$REALM/protocol/oid4vc/credential" \
  --header 'Content-Type: application/json' \
  --header "Authorization: Bearer ${credential_access_token}" \
  --data "$CREDENTIAL_DATA" | jq -r '.credential'