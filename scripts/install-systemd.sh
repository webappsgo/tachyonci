#!/bin/bash
# TachyonCI systemd service installer for Linux
set -e

SERVICE_NAME="tachyonci"
BINARY_NAME="tachyonci"
SERVICE_USER="tachyonci"
SERVICE_GROUP="tachyonci"
INSTALL_DIR="/usr/local/bin"
CONFIG_DIR="/etc/casapps/tachyonci"
DATA_DIR="/var/lib/casapps/tachyonci"
LOG_DIR="/var/log/casapps/tachyonci"
CACHE_DIR="/var/cache/casapps/tachyonci"
BACKUP_DIR="/mnt/Backups/casapps/tachyonci"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
LEGACY_SERVICE_FILE="/etc/systemd/system/casci.service"

echo "Installing TachyonCI systemd service..."

# Check if running as root
if [ "$EUID" -ne 0 ]; then
  echo "Error: This script must be run as root"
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
    echo "Error: both legacy and new directories exist: $old_path and $new_path" >&2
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

echo "Migrating existing casci service identity when present..."
if [ -L "$LEGACY_SERVICE_FILE" ]; then
  echo "Error: refusing to remove symlinked legacy systemd unit: $LEGACY_SERVICE_FILE" >&2
  exit 1
fi
if [ -f "$LEGACY_SERVICE_FILE" ]; then
  systemctl stop casci
  systemctl disable casci || true
fi
__migrate_legacy_directory "/etc/casapps/casci" "$CONFIG_DIR"
__migrate_legacy_directory "/var/lib/casapps/casci" "$DATA_DIR"
__migrate_legacy_directory "/var/log/casapps/casci" "$LOG_DIR"
__migrate_legacy_directory "/var/cache/casapps/casci" "$CACHE_DIR"
__migrate_legacy_directory "/mnt/Backups/casapps/casci" "$BACKUP_DIR"

if getent group casci >/dev/null 2>&1; then
  if getent group "$SERVICE_GROUP" >/dev/null 2>&1; then
    echo "Error: both casci and $SERVICE_GROUP service groups exist" >&2
    exit 1
  fi
  groupmod --new-name "$SERVICE_GROUP" casci
fi
if getent passwd casci >/dev/null 2>&1; then
  if getent passwd "$SERVICE_USER" >/dev/null 2>&1; then
    echo "Error: both casci and $SERVICE_USER service accounts exist" >&2
    exit 1
  fi
  usermod --login "$SERVICE_USER" --home "$DATA_DIR" casci
fi
if [ -f "$LEGACY_SERVICE_FILE" ]; then
  rm -- "$LEGACY_SERVICE_FILE"
fi
systemctl daemon-reload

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

# Create service user and group
echo "Creating service user and group..."
if ! getent group "$SERVICE_GROUP" >/dev/null 2>&1; then
  groupadd --system "$SERVICE_GROUP"
  echo "Created group: $SERVICE_GROUP"
fi

if ! getent passwd "$SERVICE_USER" >/dev/null 2>&1; then
  useradd --system --gid "$SERVICE_GROUP" --shell /sbin/nologin \
    --comment "TachyonCI Service User" --home-dir "$DATA_DIR" "$SERVICE_USER"
  echo "Created user: $SERVICE_USER"
fi

# Create directories
echo "Creating directories..."
mkdir -p "$DATA_DIR"
mkdir -p "$LOG_DIR"
mkdir -p "$CACHE_DIR"
mkdir -p "$CONFIG_DIR"
mkdir -p "$DATA_DIR/artifacts"
mkdir -p "$DATA_DIR/cache"

# Install binary
echo "Installing binary to $INSTALL_DIR..."
cp "$BINARY_PATH" "$INSTALL_DIR/$BINARY_NAME"
chmod 755 "$INSTALL_DIR/$BINARY_NAME"
chown root:root "$INSTALL_DIR/$BINARY_NAME"

# Set directory permissions
echo "Setting directory permissions..."
chown -R "$SERVICE_USER:$SERVICE_GROUP" "$DATA_DIR"
chown -R "$SERVICE_USER:$SERVICE_GROUP" "$LOG_DIR"
chown -R "$SERVICE_USER:$SERVICE_GROUP" "$CACHE_DIR"
chown -R "$SERVICE_USER:$SERVICE_GROUP" "$CONFIG_DIR"
chmod 755 "$DATA_DIR"
chmod 755 "$LOG_DIR"

# Install service file
echo "Installing systemd service file..."
if [ -f "./scripts/tachyonci.service" ]; then
  cp "./scripts/tachyonci.service" "$SERVICE_FILE"
else
  echo "Error: Service file not found at ./scripts/tachyonci.service"
  exit 1
fi

chmod 644 "$SERVICE_FILE"

# Reload systemd
echo "Reloading systemd..."
systemctl daemon-reload

# Enable service
echo "Enabling service..."
systemctl enable "$SERVICE_NAME"

echo ""
echo "✓ Installation complete!"
echo ""
echo "Service commands:"
echo "  Start:   sudo systemctl start $SERVICE_NAME"
echo "  Stop:    sudo systemctl stop $SERVICE_NAME"
echo "  Restart: sudo systemctl restart $SERVICE_NAME"
echo "  Status:  sudo systemctl status $SERVICE_NAME"
echo "  Logs:    sudo journalctl -u $SERVICE_NAME -f"
echo ""
echo "Configuration:"
echo "  Data directory: $DATA_DIR"
echo "  Log directory:  $LOG_DIR"
echo "  Binary:         $INSTALL_DIR/$BINARY_NAME"
echo "  Service file:   $SERVICE_FILE"
echo ""
echo "To start the service now, run:"
echo "  sudo systemctl start $SERVICE_NAME"
