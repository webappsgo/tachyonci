#!/bin/bash
# TachyonCI launchd service installer for macOS
set -e

SERVICE_NAME="io.github.casapps.tachyonci"
BINARY_NAME="tachyonci"
SERVICE_USER="_tachyonci"
SERVICE_GROUP="_tachyonci"
INSTALL_DIR="/usr/local/bin"
CONFIG_DIR="/Library/Application Support/casapps/tachyonci"
DATA_DIR="/Library/Application Support/casapps/tachyonci/data"
LOG_DIR="/Library/Logs/casapps/tachyonci"
CACHE_DIR="/Library/Caches/casapps/tachyonci"
BACKUP_DIR="/Library/Backups/casapps/tachyonci"
PLIST_FILE="/Library/LaunchDaemons/${SERVICE_NAME}.plist"
LEGACY_PLIST_FILE="/Library/LaunchDaemons/com.casapps.casci.plist"

echo "Installing TachyonCI launchd service for macOS..."

# Check if running as root
if [ "$EUID" -ne 0 ]; then
  echo "Error: This script must be run as root (use sudo)"
  exit 1
fi

__migrate_legacy_directory() {
  local old_path="$1"
  local new_path="$2"
  if [ -L "$old_path" ]; then
    echo "Error: refusing to migrate symlinked legacy directory: $old_path" >&2
    exit 1
  fi
  if [ -e "$old_path" ] && [ -e "$new_path" ]; then
    echo "Error: both legacy and TachyonCI directories exist: $old_path and $new_path" >&2
    exit 1
  fi
  if [ -e "$old_path" ] && [ ! -d "$old_path" ]; then
    echo "Error: legacy path is not a directory: $old_path" >&2
    exit 1
  fi
  if [ -d "$old_path" ]; then
    mkdir -p "${new_path%/*}"
    mv -- "$old_path" "$new_path"
    echo "Migrated $old_path to $new_path"
  fi
}

# Detect binary location
if [ -f "./tachyonci" ]; then
  BINARY_PATH="./tachyonci"
elif [ -f "./bin/tachyonci" ]; then
  BINARY_PATH="./bin/tachyonci"
elif [ -f "./binaries/tachyonci" ]; then
  BINARY_PATH="./binaries/tachyonci"
else
  echo "Error: TachyonCI binary not found"
  exit 1
fi

echo "Found binary: $BINARY_PATH"

__migrate_legacy_directory "/Library/Application Support/casapps/casci" "$CONFIG_DIR"
__migrate_legacy_directory "/usr/local/var/casci" "$DATA_DIR"
__migrate_legacy_directory "/Library/Logs/casapps/casci" "$LOG_DIR"
__migrate_legacy_directory "/usr/local/var/log/casci" "$LOG_DIR"
__migrate_legacy_directory "/Library/Caches/casapps/casci" "$CACHE_DIR"
__migrate_legacy_directory "/Library/Backups/casapps/casci" "$BACKUP_DIR"
launchctl bootout system/com.casapps.casci 2>/dev/null || true
if [ -e "$LEGACY_PLIST_FILE" ]; then
  if [ -L "$LEGACY_PLIST_FILE" ]; then
    echo "Error: refusing to remove symlinked legacy launchd plist: $LEGACY_PLIST_FILE" >&2
    exit 1
  fi
  rm -- "$LEGACY_PLIST_FILE"
fi

# Find available UID/GID in system range (100-499, working down from 499)
echo "Creating service user and group..."
AVAILABLE_ID=""
for id in $(seq 499 -1 100); do
  if ! dscl . -read /Groups "_tachyonci_$id" &>/dev/null &&
    ! dscl . -read /Users "_tachyonci_$id" &>/dev/null; then
    AVAILABLE_ID=$id
    break
  fi
done

if [ -z "$AVAILABLE_ID" ]; then
  echo "Error: No available UID/GID in range 100-499"
  exit 1
fi

# Create group
if ! dscl . -read /Groups "$SERVICE_GROUP" &>/dev/null; then
  dscl . -create /Groups "$SERVICE_GROUP"
  dscl . -create /Groups "$SERVICE_GROUP" PrimaryGroupID "$AVAILABLE_ID"
  dscl . -create /Groups "$SERVICE_GROUP" RealName "TachyonCI Service Group"
  dscl . -create /Groups "$SERVICE_GROUP" Password "*"
  echo "Created group: $SERVICE_GROUP (GID: $AVAILABLE_ID)"
fi

# Create user
if ! dscl . -read /Users "$SERVICE_USER" &>/dev/null; then
  dscl . -create /Users "$SERVICE_USER"
  dscl . -create /Users "$SERVICE_USER" UniqueID "$AVAILABLE_ID"
  dscl . -create /Users "$SERVICE_USER" PrimaryGroupID "$AVAILABLE_ID"
  dscl . -create /Users "$SERVICE_USER" UserShell /usr/bin/false
  dscl . -create /Users "$SERVICE_USER" NFSHomeDirectory /var/empty
  dscl . -create /Users "$SERVICE_USER" RealName "TachyonCI Service User"
  dscl . -create /Users "$SERVICE_USER" Password "*"
  # Hide from login window
  dscl . -create /Users "$SERVICE_USER" IsHidden 1
  defaults write /Library/Preferences/com.apple.loginwindow HiddenUsersList -array-add "$SERVICE_USER"
  echo "Created user: $SERVICE_USER (UID: $AVAILABLE_ID)"
fi

# Create directories
echo "Creating directories..."
mkdir -p "$DATA_DIR"
mkdir -p "$LOG_DIR"
mkdir -p "$CACHE_DIR"
mkdir -p "$BACKUP_DIR"
mkdir -p "$CONFIG_DIR"
mkdir -p "$DATA_DIR/artifacts"
mkdir -p "$DATA_DIR/cache"

# Install binary
echo "Installing binary to $INSTALL_DIR..."
cp "$BINARY_PATH" "$INSTALL_DIR/$BINARY_NAME"
chmod 755 "$INSTALL_DIR/$BINARY_NAME"
chown root:wheel "$INSTALL_DIR/$BINARY_NAME"

# Set directory permissions
echo "Setting directory permissions..."
chown -R "$SERVICE_USER:$SERVICE_GROUP" "$DATA_DIR"
chown -R "$SERVICE_USER:$SERVICE_GROUP" "$LOG_DIR"
chown -R "$SERVICE_USER:$SERVICE_GROUP" "$CACHE_DIR"
chown -R "$SERVICE_USER:$SERVICE_GROUP" "$BACKUP_DIR"
chmod 755 "$DATA_DIR"
chmod 755 "$LOG_DIR"

# Install plist file
echo "Installing launchd plist file..."
if [ -f "./scripts/io.github.casapps.tachyonci.plist" ]; then
  cp "./scripts/io.github.casapps.tachyonci.plist" "$PLIST_FILE"
else
  echo "Error: Plist file not found at ./scripts/io.github.casapps.tachyonci.plist"
  exit 1
fi

chmod 644 "$PLIST_FILE"
chown root:wheel "$PLIST_FILE"

# Load service
echo "Loading service..."
launchctl load "$PLIST_FILE"

echo ""
echo "✓ Installation complete!"
echo ""
echo "Service commands:"
echo "  Start:   sudo launchctl start $SERVICE_NAME"
echo "  Stop:    sudo launchctl stop $SERVICE_NAME"
echo "  Restart: sudo launchctl stop $SERVICE_NAME && sudo launchctl start $SERVICE_NAME"
echo "  Status:  sudo launchctl list | grep -- tachyonci"
echo "  Logs:    tail -f $LOG_DIR/stdout.log"
echo ""
echo "Configuration:"
echo "  Data directory: $DATA_DIR"
echo "  Log directory:  $LOG_DIR"
echo "  Binary:         $INSTALL_DIR/$BINARY_NAME"
echo "  Plist file:     $PLIST_FILE"
echo ""
echo "The service has been loaded and will start automatically on boot."
