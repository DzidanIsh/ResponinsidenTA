#!/bin/bash

# ==============================================================================
# SOC INCIDENT RESPONSE SYSTEM - UNIFIED INSTALLATION SCRIPT
# ==============================================================================
# Script Instalasi Terpadu Sistem SOC (Security Operations Center)
# Berdasarkan NIST 800-61r2 Incident Response Life Cycle Framework
# Components: Wazuh Server/Agent, MISP, YARA, ClamAV, Monitoring Server, Custom Scripts
# ------------------------------------------------------------------------------------

set -e  # Exit on any error

SCRIPT_DIR=$( cd -- "$( dirname -- "${BASH_SOURCE[0]}" )" &> /dev/null && pwd )

# ==============================================================================
# ENHANCED LOGGING SYSTEM
# ==============================================================================

# Definisikan path file log terpusat dengan timestamp
LOG_TIMESTAMP=$(date '+%Y%m%d_%H%M%S')
LOG_FILE="/var/log/soc_unified_install_${LOG_TIMESTAMP}.log"
LOG_DIR="/var/log/soc-installation"

# Buat direktori log jika belum ada
mkdir -p "$LOG_DIR"

# Inisialisasi file log dengan header lengkap
cat > "$LOG_FILE" << EOF
===============================================================================
SOC UNIFIED INSTALLATION LOG
===============================================================================
Installation Started: $(date '+%Y-%m-%d %H:%M:%S')
Script Version: 3.0 (Unified)
Script Path: $SCRIPT_DIR
Log File: $LOG_FILE
System Info: $(uname -a)
User: $(whoami)
Working Directory: $(pwd)
===============================================================================

EOF

chmod 640 "$LOG_FILE"

# Fungsi logging yang ditingkatkan
log_message() {
    local level="$1"
    local message="$2"
    local timestamp=$(date '+%Y-%m-%d %H:%M:%S')
    local log_entry="[$level] $timestamp - $message"
    
    # Tulis ke file log
    echo "$log_entry" >> "$LOG_FILE"
    
    # Tampilkan ke console dengan warna
    case $level in
        "INFO")
            echo -e "\e[34m[INFO]\e[0m $timestamp - $message"
            ;;
        "SUCCESS")
            echo -e "\e[32m[SUCCESS]\e[0m $timestamp - $message"
            ;;
        "WARNING")
            echo -e "\e[33m[WARNING]\e[0m $timestamp - $message"
            ;;
        "ERROR")
            echo -e "\e[31m[ERROR]\e[0m $timestamp - $message" >&2
            ;;
        "DEBUG")
            if [[ "${DEBUG_MODE:-false}" == "true" ]]; then
                echo -e "\e[36m[DEBUG]\e[0m $timestamp - $message"
            fi
            echo "$log_entry" >> "$LOG_FILE"
            ;;
    esac
}

# Fungsi untuk menampilkan pesan error dan keluar
error_exit() {
    local msg="$1"
    local timestamp=$(date '+%Y-%m-%d %H:%M:%S')
    
    log_message "ERROR" "$msg"
    echo "===============================================================================" >> "$LOG_FILE"
    echo "INSTALLATION FAILED at $timestamp" >> "$LOG_FILE"
    echo "Last Error: $msg" >> "$LOG_FILE"
    echo "===============================================================================" >> "$LOG_FILE"
    
    # Simpan log ke direktori log dengan nama yang mudah ditemukan
    cp "$LOG_FILE" "$LOG_DIR/installation_failed_${LOG_TIMESTAMP}.log"
    
    exit 1
}

# Fungsi untuk menampilkan pesan sukses
success_msg() {
    log_message "SUCCESS" "$1"
}

# Fungsi untuk menampilkan pesan info
info_msg() {
    log_message "INFO" "$1"
}

# Fungsi untuk menampilkan pesan peringatan
warning_msg() {
    log_message "WARNING" "$1"
}

# Fungsi untuk debug (hanya tampil jika DEBUG_MODE=true)
debug_msg() {
    log_message "DEBUG" "$1"
}

# Fungsi untuk mencatat command yang dijalankan
log_command() {
    local cmd="$1"
    debug_msg "Executing command: $cmd"
    echo "[COMMAND] $(date '+%Y-%m-%d %H:%M:%S') - $cmd" >> "$LOG_FILE"
}

# Fungsi untuk mencatat output command
log_output() {
    local output="$1"
    echo "[OUTPUT] $(date '+%Y-%m-%d %H:%M:%S') - $output" >> "$LOG_FILE"
}

# Fungsi untuk mencatat error command
log_error() {
    local error="$1"
    echo "[ERROR] $(date '+%Y-%m-%d %H:%M:%S') - $error" >> "$LOG_FILE"
}

# Fungsi untuk menjalankan command dengan logging
run_command() {
    local cmd="$1"
    local description="${2:-Executing command}"
    
    info_msg "$description"
    log_command "$cmd"
    
    if output=$(eval "$cmd" 2>&1); then
        log_output "$output"
        return 0
    else
        local exit_code=$?
        log_error "$output"
        error_exit "Command failed with exit code $exit_code: $cmd"
    fi
}

# Fungsi untuk menjalankan command dengan output yang tidak di-log (untuk password input)
run_command_silent() {
    local cmd="$1"
    local description="${2:-Executing command}"
    
    info_msg "$description"
    log_command "$cmd"
    
    if eval "$cmd" >/dev/null 2>&1; then
        return 0
    else
        local exit_code=$?
        error_exit "Command failed with exit code $exit_code: $cmd"
    fi
}

# ==============================================================================
# UTILITY FUNCTIONS
# ==============================================================================

# Fungsi untuk memvalidasi IP address
validate_ip() {
    local ip=$1
    if [[ $ip =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]]; then
        IFS='.' read -r -a ip_parts <<< "$ip"
        for part in "${ip_parts[@]}"; do
            if [ "$part" -gt 255 ] || [ "$part" -lt 0 ]; then
                return 1
            fi
        done
        return 0
    fi
    return 1
}

# Fungsi untuk memvalidasi path
validate_path() {
    local path=$1
    if [[ "$path" =~ ^/ ]]; then
        return 0
    fi
    return 1
}

# Fungsi untuk memeriksa apakah script dijalankan sebagai root
check_root() {
    if [[ $EUID -ne 0 ]]; then
        error_exit "Script ini harus dijalankan sebagai root"
    fi
}

# Fungsi untuk memeriksa koneksi internet
check_internet() {
    info_msg "Memeriksa koneksi internet..."
    if ! ping -c 1 -W 5 8.8.8.8 &> /dev/null; then
        error_exit "Tidak ada koneksi internet. Pastikan sistem terhubung ke internet."
    fi
    success_msg "Koneksi internet tersedia"
}

# Fungsi untuk memeriksa sistem operasi
check_os() {
    info_msg "Memeriksa sistem operasi..."
    
    if [[ -f /etc/debian_version ]]; then
        OS_TYPE="debian"
        OS_VERSION=$(cat /etc/debian_version)
        info_msg "Sistem operasi terdeteksi: Debian/Ubuntu ($OS_VERSION)"
    elif [[ -f /etc/redhat-release ]]; then
        OS_TYPE="redhat"
        OS_VERSION=$(cat /etc/redhat-release)
        info_msg "Sistem operasi terdeteksi: RHEL/CentOS/Fedora ($OS_VERSION)"
    else
        warning_msg "Sistem operasi tidak dikenali. Script mungkin tidak berfungsi dengan baik."
        OS_TYPE="unknown"
    fi
}

# ==============================================================================
# FUNGSI INSTALASI WAZUH (Dari wazuhinstall.sh)
# ==============================================================================

# ==============================================================================
# FUNGSI INSTALASI MISP (Dari setup.sh)
# ==============================================================================

# Function to check MISP dependencies
check_misp_dependencies() {
    info_msg "Checking MISP dependencies..."
    if ! command -v docker &> /dev/null; then
        error_exit "Error: 'docker' is not installed. Please install Docker first."
    fi
    if ! command -v docker-compose &> /dev/null; then
        error_exit "Error: 'docker-compose' is not installed. Please install Docker Compose first."
    fi
    success_msg "MISP dependencies are satisfied."
}

# Function to wait for MISP to become available
wait_for_misp() {
    info_msg "Waiting for MISP to become available... This may take several minutes."
    until curl --output /dev/null --silent --head --fail --insecure https://localhost; do
        printf '.'
        sleep 5
    done
    success_msg "MISP is up and running!"
}

# Function to install and setup MISP
install_misp() {
    info_msg "Memulai instalasi MISP..."
    
    # MISP Configuration
    MISP_INSTALL_DIR="/opt/misp-docker"
    MISP_DOCKER_COMPOSE_URL="https://raw.githubusercontent.com/misp/misp-docker/main/docker-compose.yml"
    
    # Detail untuk pengguna API yang akan dibuat
    ORG_NAME="Wazuh-IR-Automation"
    USER_EMAIL_FOR_KEY="wazuh-automation@localhost.local"
    USER_COMMENT="API key for Wazuh Active Response integration"
    
    check_misp_dependencies
    
    # Periksa apakah kontainer MISP sudah berjalan
    MISP_CONTAINER_ID=$(docker ps -q --filter "name=misp-server")
    
    if [ -z "$MISP_CONTAINER_ID" ]; then
        info_msg "MISP container not found. Starting installation process..."
        
        # 1. Buat direktori instalasi
        info_msg "Creating installation directory at ${MISP_INSTALL_DIR}..."
        run_command "mkdir -p '$MISP_INSTALL_DIR'" "Creating MISP installation directory"
        cd "$MISP_INSTALL_DIR"
        
        # 2. Unduh file docker-compose.yml
        info_msg "Downloading latest misp-docker docker-compose.yml..."
        run_command "curl -o docker-compose.yml '$MISP_DOCKER_COMPOSE_URL'" "Downloading MISP docker-compose file"
        
        # 3. Jalankan MISP menggunakan docker-compose
        info_msg "Starting MISP containers in detached mode (-d)..."
        run_command "docker-compose up -d" "Starting MISP containers"
        
        # 4. Tunggu hingga MISP benar-benar siap
        wait_for_misp
        
        success_msg "MISP installation completed successfully."
    else
        success_msg "MISP is already installed and running."
        # Pastikan kita berada di direktori yang benar untuk perintah exec
        cd "$MISP_INSTALL_DIR"
    fi
    
    # Pengambilan API Key
    info_msg "Attempting to create/retrieve API key for user '${USER_EMAIL_FOR_KEY}'..."
    
    # Dapatkan email admin default dari dalam kontainer
    ADMIN_EMAIL=$(docker-compose exec -T misp-server cat /var/www/MISP/app/Config/config.php | grep "'email' =>" | head -1 | sed "s/.*'email' => '\([^']*\)'.*/\1/")
    
    if [ -z "$ADMIN_EMAIL" ]; then
        warning_msg "Could not automatically determine admin email. Defaulting to 'admin@admin.test'."
        ADMIN_EMAIL="admin@admin.test"
    fi
    
    info_msg "Using admin email: ${ADMIN_EMAIL}"
    
    # Gunakan perintah 'cake' di dalam kontainer untuk membuat pengguna dan mendapatkan kuncinya
    API_KEY_OUTPUT=$(docker-compose exec -T misp-server \
        /var/www/MISP/app/Console/cake Admin setApiUser "$ADMIN_EMAIL" "$ORG_NAME" "$USER_EMAIL_FOR_KEY" "$USER_COMMENT")
    
    # Ekstrak kunci API dari output
    MISP_KEY=$(echo "$API_KEY_OUTPUT" | grep 'Auth key:' | awk '{print $3}')
    
    if [ -n "$MISP_KEY" ]; then
        success_msg "Successfully retrieved API Key!"
        echo "------------------------------------------------------------------"
        echo "Your MISP API Key is: $MISP_KEY"
        echo "------------------------------------------------------------------"
        echo "Simpan kunci ini di tempat yang aman. Anda akan membutuhkannya untuk"
        echo "mengkonfigurasi skrip integrasi Wazuh."
        
        # Update config.conf dengan API key yang baru
        if [ -f "/etc/soc-config/config.conf" ]; then
            sed -i "s/MISP_KEY=.*/MISP_KEY=\"$MISP_KEY\"/" /etc/soc-config/config.conf
            success_msg "MISP API Key berhasil diupdate di config.conf"
        fi
    else
        error_exit "Error: Failed to retrieve API Key."
        info_msg "Please check the logs using 'docker-compose logs -f' in '${MISP_INSTALL_DIR}'."
    fi
    
    success_msg "MISP setup completed successfully!"
}

# ==============================================================================
# FUNGSI INSTALASI SERVER MONITORING (Dari setup.sh)
# ==============================================================================

# Function to setup monitoring server (backup repository)
install_monitoring_server() {
    info_msg "Memulai instalasi Server Monitoring (Backup Repository)..."
    
    # Tentukan direktori untuk menyimpan backup
    info_msg "Menentukan direktori untuk menyimpan backup Git dan arsip dinamis..."
    read -r -p "Masukkan path direktori utama backup (default: /var/backup/web_backups): " MAIN_BACKUP_DIR
    MAIN_BACKUP_DIR=${MAIN_BACKUP_DIR:-/var/backup/web_backups}

    # Path untuk backup Git (repositori bare)
    GIT_BACKUP_SUBDIR="git_repo" # Nama subdirektori untuk Git
    ACTUAL_GIT_BACKUP_PATH="$MAIN_BACKUP_DIR/$GIT_BACKUP_SUBDIR"

    # Path untuk backup file dinamis (arsip .tar.gz)
    DYNAMIC_BACKUP_SUBDIR="dynamic_archives" # Nama subdirektori untuk arsip dinamis
    ACTUAL_DYNAMIC_BACKUP_PATH="$MAIN_BACKUP_DIR/$DYNAMIC_BACKUP_SUBDIR"

    # Buat direktori backup jika belum ada
    if [ ! -d "$ACTUAL_GIT_BACKUP_PATH" ]; then
        info_msg "Membuat direktori backup Git: $ACTUAL_GIT_BACKUP_PATH"
        run_command "mkdir -p '$ACTUAL_GIT_BACKUP_PATH'" "Creating Git backup directory"
    fi
    if [ ! -d "$ACTUAL_DYNAMIC_BACKUP_PATH" ]; then
        info_msg "Membuat direktori backup dinamis: $ACTUAL_DYNAMIC_BACKUP_PATH"
        run_command "mkdir -p '$ACTUAL_DYNAMIC_BACKUP_PATH'" "Creating dynamic backup directory"
    fi

    # Membuat pengguna khusus untuk backup
    echo ""
    info_msg "Pengaturan Pengguna Khusus untuk Menerima Backup"
    echo "----------------------------------------------------"
    read -r -p "Apakah Anda ingin membuat pengguna sistem khusus untuk menerima backup via SSH? (y/n, default: y): " CREATE_USER
    CREATE_USER=${CREATE_USER:-y}

    BACKUP_USER="" # Akan diisi jika CREATE_USER=y

    if [[ "$CREATE_USER" == "y" || "$CREATE_USER" == "Y" ]]; then
        read -r -p "Masukkan nama pengguna untuk backup (default: webbackupuser): " INPUT_BACKUP_USER
        BACKUP_USER=${INPUT_BACKUP_USER:-webbackupuser}
        
        if id "$BACKUP_USER" &>/dev/null; then
            info_msg "Pengguna '$BACKUP_USER' sudah ada."
        else
            info_msg "Membuat pengguna '$BACKUP_USER'..."
            run_command "useradd -r -m -s /bin/bash '$BACKUP_USER' -c 'Web Backup Receiver User'" "Creating backup user"
            success_msg "Pengguna '$BACKUP_USER' berhasil dibuat."
        fi
        
        info_msg "Mengatur kepemilikan direktori backup untuk pengguna '$BACKUP_USER'..."
        run_command "chown -R '$BACKUP_USER:$BACKUP_USER' '$MAIN_BACKUP_DIR'" "Setting ownership of backup directory"
        run_command "chmod -R u=rwx,g=,o= '$MAIN_BACKUP_DIR'" "Setting permissions of backup directory"

        # Inisialisasi repository Git bare
        info_msg "Menginisialisasi repository Git bare di '$ACTUAL_GIT_BACKUP_PATH'..."
        if [ -d "$ACTUAL_GIT_BACKUP_PATH/.git" ] || [ "$(ls -A "$ACTUAL_GIT_BACKUP_PATH")" ]; then
            read -r -p "Direktori '$ACTUAL_GIT_BACKUP_PATH' sudah ada isinya atau tampak seperti repo. Inisialisasi ulang? (Data lama di path ini akan hilang jika ya) (y/N): " REINIT_BARE_GIT
            REINIT_BARE_GIT=${REINIT_BARE_GIT:-N}
            if [[ "$REINIT_BARE_GIT" == "y" || "$REINIT_BARE_GIT" == "Y" ]]; then
                run_command "rm -rf '${ACTUAL_GIT_BACKUP_PATH:?}/'*" "Removing existing Git repository"
                run_command "sudo -u '$BACKUP_USER' git init --bare '$ACTUAL_GIT_BACKUP_PATH'" "Reinitializing Git bare repository"
                success_msg "Repository Git bare berhasil diinisialisasi ulang."
            else
                info_msg "Inisialisasi Git bare dilewati."
            fi
        else
            run_command "sudo -u '$BACKUP_USER' git init --bare '$ACTUAL_GIT_BACKUP_PATH'" "Initializing Git bare repository"
            success_msg "Repository Git bare berhasil diinisialisasi."
        fi
        
        # Mengatur SSH untuk pengguna backup
        USER_SSH_DIR="/home/$BACKUP_USER/.ssh"
        info_msg "Memastikan direktori SSH '$USER_SSH_DIR' dan 'authorized_keys' ada untuk pengguna '$BACKUP_USER'..."
        run_command "sudo -u '$BACKUP_USER' mkdir -p '$USER_SSH_DIR'" "Creating SSH directory for backup user"
        run_command "sudo -u '$BACKUP_USER' touch '$USER_SSH_DIR/authorized_keys'" "Creating authorized_keys file"
        run_command "sudo -u '$BACKUP_USER' chmod 700 '$USER_SSH_DIR'" "Setting SSH directory permissions"
        run_command "sudo -u '$BACKUP_USER' chmod 600 '$USER_SSH_DIR/authorized_keys'" "Setting authorized_keys permissions"
        success_msg "Setup direktori SSH untuk '$BACKUP_USER' selesai."
        
        echo ""
        info_msg "--- INSTRUKSI PENTING UNTUK SERVER WEB ---"
        echo "Untuk mengizinkan server web melakukan push backup ke server monitoring ini:"
        echo "1. Di SERVER WEB, pastikan Anda memiliki SSH key pair untuk user root (atau user yang menjalankan backup)."
        echo "   Kunci publiknya (biasanya di '/root/.ssh/id_rsa_web_backup.pub') perlu disalin."
        echo "2. Di SERVER MONITORING INI, tambahkan isi kunci publik tersebut ke dalam file:"
        echo "   $USER_SSH_DIR/authorized_keys"
        echo "3. Pastikan pengguna '$BACKUP_USER' adalah pemilik file tersebut dan memiliki izin yang benar (chmod 600)."
        echo "--------------------------------------------"

    else # Jika tidak membuat pengguna khusus, backup akan diterima oleh root
        BACKUP_USER="root" # Backup akan menggunakan root jika tidak ada user khusus
        warning_msg "PERINGATAN: Tidak ada pengguna khusus yang dibuat. Backup akan diterima sebagai pengguna 'root'. Ini kurang aman."
        info_msg "Pastikan direktori '$MAIN_BACKUP_DIR' dapat ditulis oleh root."
        run_command "chown -R 'root:root' '$MAIN_BACKUP_DIR'" "Setting root ownership of backup directory"
        run_command "chmod -R u=rwx,g=,o= '$MAIN_BACKUP_DIR'" "Setting root permissions of backup directory"

        info_msg "Menginisialisasi repository Git bare di '$ACTUAL_GIT_BACKUP_PATH' sebagai root..."
        if [ -d "$ACTUAL_GIT_BACKUP_PATH/.git" ] || [ "$(ls -A "$ACTUAL_GIT_BACKUP_PATH")" ]; then
             read -r -p "Direktori '$ACTUAL_GIT_BACKUP_PATH' sudah ada isinya atau tampak seperti repo. Inisialisasi ulang? (Data lama di path ini akan hilang jika ya) (y/N): " REINIT_BARE_GIT
            REINIT_BARE_GIT=${REINIT_BARE_GIT:-N}
            if [[ "$REINIT_BARE_GIT" == "y" || "$REINIT_BARE_GIT" == "Y" ]]; then
                run_command "rm -rf '${ACTUAL_GIT_BACKUP_PATH:?}/'*" "Removing existing Git repository"
                run_command "git init --bare '$ACTUAL_GIT_BACKUP_PATH'" "Reinitializing Git bare repository as root"
                success_msg "Repository Git bare berhasil diinisialisasi ulang."
            else
                info_msg "Inisialisasi Git bare dilewati."
            fi
        else
            run_command "git init --bare '$ACTUAL_GIT_BACKUP_PATH'" "Initializing Git bare repository as root"
            success_msg "Repository Git bare berhasil diinisialisasi."
        fi
        info_msg "SSH key dari server web perlu ditambahkan ke '/root/.ssh/authorized_keys' di server monitoring ini."
    fi

    # Konfigurasi Monitoring Server Ini Sendiri (Opsional)
    echo ""
    info_msg "Konfigurasi Monitoring untuk Server Backup Ini Sendiri (Opsional)"
    echo "-------------------------------------------------------------------"
    read -r -p "Apakah Anda ingin menginstal Wazuh Agent untuk memonitor server backup ini sendiri? (y/n, default: n): " INSTALL_WAZUH_AGENT_LOCAL
    INSTALL_WAZUH_AGENT_LOCAL=${INSTALL_WAZUH_AGENT_LOCAL:-n}

    if [[ "$INSTALL_WAZUH_AGENT_LOCAL" == "y" || "$INSTALL_WAZUH_AGENT_LOCAL" == "Y" ]]; then
        info_msg "Memulai instalasi Wazuh Agent untuk server backup ini..."
        
        if ! command -v apt-key &> /dev/null || ! command -v tee &> /dev/null ; then
            run_command "apt-get install -y gnupg apt-transport-https" "Installing gnupg and apt-transport-https"
        fi

        run_command "curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import && chmod 644 /usr/share/keyrings/wazuh.gpg" "Importing Wazuh GPG key"
        run_command "echo 'deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main' | tee /etc/apt/sources.list.d/wazuh.list" "Adding Wazuh repository"
        
        run_command "apt-get update -y" "Updating package list after adding Wazuh repository"
        run_command "apt-get install -y wazuh-agent" "Installing Wazuh Agent"
        
        read -r -p "Masukkan alamat IP Wazuh Manager untuk agent ini: " WAZUH_MANAGER_IP_FOR_AGENT
        while [[ -z "$WAZUH_MANAGER_IP_FOR_AGENT" ]]; do
            read -r -p "Alamat IP Wazuh Manager tidak boleh kosong. Masukkan IP: " WAZUH_MANAGER_IP_FOR_AGENT
        done
        
        # Konfigurasi Wazuh Agent (ossec.conf)
        run_command "sed -i 's|<address>MANAGER_IP</address>|<address>$WAZUH_MANAGER_IP_FOR_AGENT</address>|g' /var/ossec/etc/ossec.conf" "Configuring Wazuh Agent manager IP"
        
        run_command "systemctl daemon-reload" "Reloading systemd daemon"
        run_command "systemctl enable wazuh-agent" "Enabling Wazuh Agent service"
        run_command "systemctl restart wazuh-agent" "Starting Wazuh Agent service"
        
        success_msg "Wazuh Agent berhasil diinstal dan dikonfigurasi untuk memonitor server backup ini."
        info_msg "Pastikan untuk mendaftarkan agent ini di Wazuh Manager."
    else
        info_msg "Instalasi Wazuh Agent untuk server backup ini dilewati."
    fi

    # Konfigurasi Git Hooks untuk Notifikasi (opsional)
    echo ""
    info_msg "Konfigurasi Git Hook untuk Notifikasi Email (Opsional)"
    echo "---------------------------------------------------------"
    read -r -p "Apakah Anda ingin mengatur notifikasi email setiap kali backup Git diterima? (y/n, default: n): " SETUP_NOTIFICATION
    SETUP_NOTIFICATION=${SETUP_NOTIFICATION:-n}

    if [[ "$SETUP_NOTIFICATION" == "y" || "$SETUP_NOTIFICATION" == "Y" ]]; then
        if ! command -v mail &> /dev/null; then
            info_msg "Command 'mail' (mailutils) tidak ditemukan. Menginstal..."
            run_command "apt-get install -y mailutils" "Installing mailutils for email notifications"
        fi

        if command -v mail &> /dev/null; then
            read -r -p "Masukkan alamat email untuk notifikasi: " NOTIFY_EMAIL
            while [[ -z "$NOTIFY_EMAIL" ]]; do
                read -r -p "Alamat email tidak boleh kosong. Masukkan alamat email: " NOTIFY_EMAIL
            done
            
            HOOK_DIR="$ACTUAL_GIT_BACKUP_PATH/hooks"
            HOOK_FILE="$HOOK_DIR/post-receive"

            info_msg "Membuat direktori hook $HOOK_DIR jika belum ada..."
            if [[ "$CREATE_USER" == "y" || "$CREATE_USER" == "Y" ]] && id "$BACKUP_USER" &>/dev/null; then
                run_command "sudo -u '$BACKUP_USER' mkdir -p '$HOOK_DIR'" "Creating hook directory as backup user"
            else
                run_command "mkdir -p '$HOOK_DIR'" "Creating hook directory"
            fi

            info_msg "Membuat skrip post-receive hook di $HOOK_FILE..."
            cat > "$HOOK_FILE" << EOF_HOOK
#!/bin/bash
# Git hook untuk mengirim notifikasi email saat menerima backup baru

REPO_NAME="\$(basename "\$(pwd)")"
COMMIT_INFO=\$(git log -1 --pretty=format:"%h - %an, %ar : %s")
SERVER_HOSTNAME=\$(hostname -f 2>/dev/null || hostname)
TIMESTAMP=\$(date +"%Y-%m-%d %H:%M:%S")

mail -s "Backup GIT Baru Diterima di \$SERVER_HOSTNAME untuk \$REPO_NAME" "$NOTIFY_EMAIL" << EOM_MAIL
Backup Git baru telah diterima di server monitoring: \$SERVER_HOSTNAME

Repository Path: \$(pwd)
Timestamp: \$TIMESTAMP
Commit Terakhir: \$COMMIT_INFO

Pesan ini dikirim otomatis dari hook post-receive.
EOM_MAIL
EOF_HOOK

            run_command "chmod +x '$HOOK_FILE'" "Making hook file executable"
            if [[ "$CREATE_USER" == "y" || "$CREATE_USER" == "Y" ]] && id "$BACKUP_USER" &>/dev/null; then
                run_command "chown '$BACKUP_USER:$BACKUP_USER' '$HOOK_FILE'" "Setting hook file ownership to backup user"
                info_msg "Kepemilikan hook diatur ke $BACKUP_USER."
            fi
            success_msg "Notifikasi email untuk backup Git baru telah dikonfigurasi di $HOOK_FILE."
            info_msg "Pastikan MTA (seperti Postfix atau ssmtp) terkonfigurasi di server ini agar perintah 'mail' berfungsi."
        else
            warning_msg "Gagal menginstal atau menemukan 'mail'. Notifikasi email dilewati."
        fi
    fi

    # Monitoring disk space untuk MAIN_BACKUP_DIR (opsional)
    echo ""
    info_msg "Monitoring Disk Space untuk Direktori Backup (Opsional)"
    echo "-----------------------------------------------------------"
    read -r -p "Apakah Anda ingin mengatur monitoring disk space untuk '$MAIN_BACKUP_DIR'? (y/n, default: y): " SETUP_DISK_MONITORING
    SETUP_DISK_MONITORING=${SETUP_DISK_MONITORING:-y}

    if [[ "$SETUP_DISK_MONITORING" == "y" || "$SETUP_DISK_MONITORING" == "Y" ]]; then
        if ! command -v mail &> /dev/null && ! command -v mailx &> /dev/null ; then
            info_msg "Command 'mail' atau 'mailx' tidak ditemukan. Menginstal mailutils..."
            run_command "apt-get install -y mailutils" "Installing mailutils for disk monitoring"
        fi

        if command -v mail &> /dev/null || command -v mailx &> /dev/null ; then
            MONITOR_SCRIPT_PATH="/usr/local/bin/monitor_backup_disk_space.sh"
            info_msg "Membuat skrip monitoring disk di $MONITOR_SCRIPT_PATH..."

            cat > "$MONITOR_SCRIPT_PATH" << EOF_DISK_MON
#!/bin/bash
# Skrip untuk memonitor penggunaan disk direktori backup

TARGET_BACKUP_DIR="\$1"
USAGE_THRESHOLD="\$2" # Persentase, misal 80
EMAIL_RECIPIENT="\$3"
SERVER_HOSTNAME=\$(hostname -f 2>/dev/null || hostname)
LOG_FILE="/var/log/backup_disk_monitor.log"
MAIL_COMMAND=\$(command -v mail || command -v mailx)

if [ -z "\$MAIL_COMMAND" ]; then
    echo "[\$(date)] Error: Perintah mail/mailx tidak ditemukan." >> "\$LOG_FILE"
    exit 1
fi

if [ ! -d "\$TARGET_BACKUP_DIR" ]; then
    echo "[\$(date)] Error: Direktori backup '\$TARGET_BACKUP_DIR' tidak ditemukan." >> "\$LOG_FILE"
    exit 1
fi

CURRENT_USAGE=\$(df "\$TARGET_BACKUP_DIR" | awk 'NR==2 {print \$5}' | sed 's/%//')

if [ -z "\$CURRENT_USAGE" ]; then
    echo "[\$(date)] Error: Tidak dapat mengambil info penggunaan disk untuk '\$TARGET_BACKUP_DIR'." >> "\$LOG_FILE"
    exit 1
fi

if [ "\$CURRENT_USAGE" -gt "\$USAGE_THRESHOLD" ]; then
    SUBJECT="[PERINGATAN] Disk Backup di \$SERVER_HOSTNAME Hampir Penuh (\$CURRENT_USAGE%)"
    MESSAGE="Penggunaan disk pada direktori backup '\$TARGET_BACKUP_DIR' di server \$SERVER_HOSTNAME telah mencapai \$CURRENT_USAGE% (Threshold: \$USAGE_THRESHOLD%).\n\nDetail Penggunaan Disk:\n\$(df -h "\$TARGET_BACKUP_DIR")\n\nHarap segera periksa dan kosongkan ruang jika perlu."
    
    echo -e "\$MESSAGE" | \$MAIL_COMMAND -s "\$SUBJECT" "\$EMAIL_RECIPIENT"
    echo "[\$(date)] Peringatan Terkirim: Penggunaan disk \$CURRENT_USAGE% melebihi threshold \$USAGE_THRESHOLD% untuk '\$TARGET_BACKUP_DIR'." >> "\$LOG_FILE"
else
    echo "[\$(date)] Info: Penggunaan disk \$CURRENT_USAGE% untuk '\$TARGET_BACKUP_DIR' masih di bawah threshold \$USAGE_THRESHOLD%." >> "\$LOG_FILE"
fi
exit 0
EOF_DISK_MON
            run_command "chmod +x '$MONITOR_SCRIPT_PATH'" "Making disk monitoring script executable"
            success_msg "Skrip monitoring disk $MONITOR_SCRIPT_PATH berhasil dibuat."

            read -r -p "Masukkan threshold penggunaan disk dalam persen (misal 80, default: 80): " DISK_THRESHOLD_INPUT
            DISK_THRESHOLD_INPUT=${DISK_THRESHOLD_INPUT:-80}
            read -r -p "Masukkan alamat email untuk notifikasi disk space: " DISK_EMAIL_INPUT
            while [[ -z "$DISK_EMAIL_INPUT" ]]; do
                read -r -p "Alamat email tidak boleh kosong. Masukkan alamat email: " DISK_EMAIL_INPUT
            done
            
            CRON_DISK_MON_ENTRY="0 7 * * * $MONITOR_SCRIPT_PATH \"$MAIN_BACKUP_DIR\" \"$DISK_THRESHOLD_INPUT\" \"$DISK_EMAIL_INPUT\""
            
            # Tambahkan ke crontab root
            run_command "(crontab -l 2>/dev/null | grep -vF '$MONITOR_SCRIPT_PATH'; echo '$CRON_DISK_MON_ENTRY') | crontab -" "Adding disk monitoring to crontab"
            success_msg "Monitoring disk space untuk direktori backup '$MAIN_BACKUP_DIR' telah diatur via cron."
            info_msg "Log monitoring disk akan ada di /var/log/backup_disk_monitor.log"
        else
            warning_msg "Gagal menginstal atau menemukan 'mail/mailx'. Monitoring disk space dilewati."
        fi
    fi

    SERVER_IP_ADDRESS=$(hostname -I | awk '{print $1}') # Ambil IP utama

    echo ""
    echo "================================================================="
    echo "      INSTALASI SERVER MONITORING BERHASIL DISELESAIKAN         "
    echo "================================================================="
    echo ""
    echo "Informasi Penting untuk Konfigurasi Server Web:"
    echo "----------------------------------------------"
    echo "IP Server Monitoring Ini: ${SERVER_IP_ADDRESS:-Mohon periksa manual}"
    echo "Pengguna SSH untuk Backup: $BACKUP_USER"
    echo "Path Tujuan Backup Git: $ACTUAL_GIT_BACKUP_PATH"
    echo "Path Tujuan Backup Dinamis (arsip): $ACTUAL_DYNAMIC_BACKUP_PATH"
    echo ""
    echo "Contoh Perintah di Server Web untuk Menambahkan Remote Git:"
    echo "   git remote add monitoring $BACKUP_USER@${SERVER_IP_ADDRESS:-<IP_SERVER_MONITORING>}:$ACTUAL_GIT_BACKUP_PATH"
    echo ""
    echo "CATATAN PENTING:"
    echo "- Format URL Git SSH yang disarankan: '$BACKUP_USER@<IP_SERVER_MONITORING>:$ACTUAL_GIT_BACKUP_PATH' (gunakan path absolut)."
    echo "- Pastikan kunci SSH publik dari server web (user root atau yang menjalankan backup) telah ditambahkan ke:"
    echo "  '/home/$BACKUP_USER/.ssh/authorized_keys' (jika $BACKUP_USER dibuat) atau '/root/.ssh/authorized_keys' (jika tidak ada user khusus) di server monitoring ini."
    echo "- Pastikan direktori '$ACTUAL_DYNAMIC_BACKUP_PATH' dapat ditulis oleh '$BACKUP_USER' (atau root) melalui rsync/scp."
    echo ""
    echo "Server monitoring ini sekarang siap menerima backup."
    echo "================================================================="
}

# ==============================================================================
# FUNGSI KONFIGURASI SOC (Dari setup.sh)
# ==============================================================================

# Function to collect user input for configuration
collect_user_config() {
    info_msg "Mengumpulkan konfigurasi dari user..."
    
    # Web directory
    read -r -p "Masukkan path direktori web server (default: /var/www/html): " WEB_DIR
    WEB_DIR=${WEB_DIR:-/var/www/html}
    
    # Backup directory
    read -r -p "Masukkan path direktori backup (default: /var/soc-backup): " BACKUP_DIR
    BACKUP_DIR=${BACKUP_DIR:-/var/soc-backup}
    
    # Quarantine directory
    read -r -p "Masukkan path direktori karantina (default: /var/soc-quarantine): " QUARANTINE_DIR
    QUARANTINE_DIR=${QUARANTINE_DIR:-/var/soc-quarantine}
    
    # Log directory
    read -r -p "Masukkan path direktori log (default: /var/log/soc-incident-response): " LOG_DIR
    LOG_DIR=${LOG_DIR:-/var/log/soc-incident-response}
    
    # Wazuh alerts file
    read -r -p "Masukkan path file alerts Wazuh (default: /var/ossec/logs/alerts/alerts.json): " WAZUH_ALERTS_FILE
    WAZUH_ALERTS_FILE=${WAZUH_ALERTS_FILE:-/var/ossec/logs/alerts/alerts.json}
    
    # Rule IDs
    read -r -p "Masukkan Rule IDs untuk defacement (default: 550,554,5501,5502,5503,5504,100001,100002): " DEFACE_RULE_IDS
    DEFACE_RULE_IDS=${DEFACE_RULE_IDS:-550,554,5501,5502,5503,5504,100001,100002}
    
    read -r -p "Masukkan Rule IDs untuk serangan (default: 5710,5712,5715,5760,100003,100004): " ATTACK_RULE_IDS
    ATTACK_RULE_IDS=${ATTACK_RULE_IDS:-5710,5712,5715,5760,100003,100004}
    
    read -r -p "Masukkan Rule IDs untuk eradication (default: 5710,5712,5715,5760,100003,100004): " ERADICATION_RULE_IDS
    ERADICATION_RULE_IDS=${ERADICATION_RULE_IDS:-5710,5712,5715,5760,100003,100004}
    
    read -r -p "Masukkan Rule IDs untuk restore (default: 100010,100011,100012): " RESTORE_RULE_IDS
    RESTORE_RULE_IDS=${RESTORE_RULE_IDS:-100010,100011,100012}
    
    # MISP Configuration
    read -r -p "Masukkan URL MISP (default: https://192.168.28.135): " MISP_URL
    MISP_URL=${MISP_URL:-https://192.168.28.135}
    
    read -r -p "Masukkan API Key MISP: " MISP_KEY
    if [[ -z "$MISP_KEY" ]]; then
        MISP_KEY="XweOnEWOtWFmIbW585H2m03R3SIZRmIKxrza73WB"
        warning_msg "Menggunakan API Key default MISP"
    fi
    
    read -r -p "Verifikasi sertifikat MISP? (y/n, default: n): " MISP_VERIFY_CERT
    if [[ "$MISP_VERIFY_CERT" =~ ^[Yy]$ ]]; then
        MISP_VERIFY_CERT="true"
    else
        MISP_VERIFY_CERT="false"
    fi
    
    # Monitoring server
    while true; do
        read -r -p "Masukkan IP server monitoring (default: 192.168.1.100): " MONITORING_SERVER
        MONITORING_SERVER=${MONITORING_SERVER:-192.168.1.100}
        if validate_ip "$MONITORING_SERVER"; then
            break
        else
            warning_msg "IP address tidak valid. Silakan coba lagi."
        fi
    done
    
    read -r -p "Masukkan username server monitoring (default: soc-backup): " MONITORING_USER
    MONITORING_USER=${MONITORING_USER:-soc-backup}
    
    read -s -p "Masukkan password server monitoring: " MONITORING_PASSWORD
    echo
    
    # Backup paths
    read -r -p "Masukkan path backup remote (default: /home/soc-backup/backups): " REMOTE_BACKUP_PATH
    REMOTE_BACKUP_PATH=${REMOTE_BACKUP_PATH:-/home/soc-backup/backups}
    
    # Web server user/group
    read -r -p "Masukkan user web server (default: www-data): " WEB_SERVER_USER
    WEB_SERVER_USER=${WEB_SERVER_USER:-www-data}
    
    read -r -p "Masukkan group web server (default: www-data): " WEB_SERVER_GROUP
    WEB_SERVER_GROUP=${WEB_SERVER_GROUP:-www-data}
    
    # Password untuk restore
    read -s -p "Masukkan password untuk restore (minimal 12 karakter): " RESTORE_PASSWORD
    echo
    if [[ ${#RESTORE_PASSWORD} -lt 12 ]]; then
        error_exit "Password harus minimal 12 karakter"
    fi
    ENCODED_PASSWORD=$(echo -n "$RESTORE_PASSWORD" | base64)
    
    success_msg "Konfigurasi user berhasil dikumpulkan"
}

# Function to create config.conf from user input
create_config_file() {
    info_msg "Membuat file config.conf..."
    
    local config_dir="/etc/soc-config"
    run_command "mkdir -p '$config_dir'" "Creating SOC config directory"
    
    cat > "$config_dir/config.conf" << EOF
# =================================================================
# SOC INCIDENT RESPONSE CONFIGURATION - NIST 800-61r2 FRAMEWORK
# =================================================================
# File konfigurasi terpusat untuk semua script IRLC
# Sesuai dengan NIST 800-61r2: Preparation, Detection & Analysis, 
# Containment, Eradication, Recovery, dan Post-Incident Activity

# =================================================================
# PREPARATION PHASE - Konfigurasi Dasar Sistem
# =================================================================

# Direktori web yang akan diproteksi
WEB_DIR="$WEB_DIR"

# Direktori backup utama
BACKUP_DIR="$BACKUP_DIR"

# Direktori karantina untuk file mencurigakan
QUARANTINE_DIR="$QUARANTINE_DIR"

# Direktori log untuk semua aktivitas IRLC
LOG_DIR="$LOG_DIR"

# Direktori konfigurasi SOC
SOC_CONFIG_DIR="$config_dir"

# =================================================================
# DETECTION & ANALYSIS PHASE - Wazuh Integration
# =================================================================

# File alerts.json utama Wazuh
WAZUH_ALERTS_FILE="$WAZUH_ALERTS_FILE"

# Direktori log Wazuh active response
WAZUH_ACTIVE_RESPONSE_LOG_DIR="/var/log/wazuh/active-response"

# Rule IDs untuk deteksi defacement
DEFACE_RULE_IDS="$DEFACE_RULE_IDS"

# Rule IDs untuk deteksi serangan
ATTACK_RULE_IDS="$ATTACK_RULE_IDS"

# Rule IDs untuk trigger eradication
ERADICATION_RULE_IDS="$ERADICATION_RULE_IDS"

# Rule IDs untuk trigger auto restore
RESTORE_RULE_IDS="$RESTORE_RULE_IDS"

# =================================================================
# CONTAINMENT PHASE - Network & System Isolation
# =================================================================

# File untuk mencatat IP yang diblokir
BLOCKED_IPS_FILE="$LOG_DIR/blocked_ips.txt"

# File halaman maintenance
MAINTENANCE_PAGE_FILENAME="maintenance.html"

# File index utama
INDEX_FILENAME="index.html"

# =================================================================
# ERADICATION PHASE - Threat Removal
# =================================================================

# Direktori YARA rules
YARA_RULES_DIR="/var/ossec/etc/rules/yara"

# Socket path ClamAV daemon
CLAMD_SOCKET="/var/run/clamav/clamd.ctl"

# Pattern mencurigakan untuk deteksi (pisahkan dengan |||)
ERADICATION_SUSPICIOUS_PATTERNS="(?i)(eval\s*\(base64_decode\s*\()|||(?i)(passthru\s*\()|||(?i)(shell_exec\s*\()|||(?i)(system\s*\()|||(?i)(exec\s*\()|||(?i)(preg_replace\s*\(.*\/e\s*\))|||(?i)(FilesMan|phpfm|P\.A\.S\.|\bWebShell\b|r57shell|c99shell)|||(?i)(document\.write\s*\(\s*unescape\s*\()|||(?i)(<iframe\s*src\s*=\s*[\"']javascript:)|||(?i)(fsockopen|pfsockopen)\s*\("

# =================================================================
# RECOVERY PHASE - System Restoration
# =================================================================

# Password untuk restore (base64 encoded)
PASSWORD="$ENCODED_PASSWORD"

# Konfigurasi monitoring server
MONITOR_IP="$MONITORING_SERVER"
MONITOR_USER="$MONITORING_USER"
MONITORING_SERVER="$MONITORING_SERVER"
MONITORING_USER="$MONITORING_USER"
MONITORING_PASSWORD="$MONITORING_PASSWORD"

# Path backup remote
REMOTE_GIT_BACKUP_PATH="/home/soc-backup/git-backup"
REMOTE_BACKUP_PATH="$REMOTE_BACKUP_PATH"
REMOTE_DYNAMIC_BACKUP_PATH="/home/soc-backup/dynamic-backup"

# File identitas SSH
SSH_IDENTITY_FILE="/home/soc-backup/.ssh/id_rsa"

# Cache direktori untuk restore dinamis
LOCAL_DYNAMIC_RESTORE_CACHE_DIR="/tmp/soc-dynamic-restore-cache"

# Backup dinamis aktif (true/false)
BACKUP_DYNAMIC="true"

# Direktori dinamis yang akan di-backup (array bash format)
DYNAMIC_DIRS=("uploads" "cache" "temp" "logs")

# User dan group web server
WEB_SERVER_USER="$WEB_SERVER_USER"
WEB_SERVER_GROUP="$WEB_SERVER_GROUP"

# =================================================================
# POST-INCIDENT ACTIVITY - Documentation & Analysis
# =================================================================

# Konfigurasi MISP untuk threat intelligence
MISP_URL="$MISP_URL"
MISP_KEY="$MISP_KEY"
MISP_VERIFY_CERT="$MISP_VERIFY_CERT"

# Direktori untuk laporan insiden
INCIDENT_REPORTS_DIR="$LOG_DIR/reports"

# File audit log
AUDIT_LOG="$LOG_DIR/audit.log"

# File log untuk MISP integration
MISP_LOG_FILE="$LOG_DIR/misp.log"

# =================================================================
# OUTPUT FILES - File Output untuk Setiap Fase
# =================================================================

# File output untuk deteksi IoC
DETECTION_OUTPUT_FILE="/tmp/active_response_500550.log"
DETECTION_LOG_FILE="/tmp/find_last_500550_debug.log"
IOC_DATA_FILE="/tmp/detected_ioc_data.json"

# File output untuk containment
CONTAINMENT_LOG_FILE="/var/log/wazuh/active-response/containment.log"

# File output untuk eradication
ERADICATION_LOG_FILE="/var/log/wazuh/active-response/eradication.log"

# File output untuk restore
RESTORE_LOG_FILE="/var/log/wazuh/active-response/restore.log"
RESTORE_AUTO_LOG_FILE="/var/log/wazuh/active-response/restore_auto.log"

# =================================================================
# SYSTEM INTEGRATION - Integrasi dengan Sistem
# =================================================================

# Timeout untuk operasi (dalam detik)
COMMAND_TIMEOUT="300"
RESTORE_TIMEOUT="600"

# Retry attempts untuk operasi yang gagal
MAX_RETRY_ATTEMPTS="3"

# Interval retry (dalam detik)
RETRY_INTERVAL="30"

# =================================================================
# SECURITY SETTINGS - Pengaturan Keamanan
# =================================================================

# Mode debug (true/false)
DEBUG_MODE="false"

# Log level (DEBUG, INFO, WARNING, ERROR)
LOG_LEVEL="INFO"

# Enkripsi backup (true/false)
ENCRYPT_BACKUP="false"

# Backup retention days
BACKUP_RETENTION_DAYS="30"
EOF

    # Set permissions
    run_command "chmod 600 '$config_dir/config.conf'" "Setting config file permissions"
    run_command "chown root:root '$config_dir/config.conf'" "Setting config file ownership"
    
    # Create symbolic link for backward compatibility
    run_command "mkdir -p '/etc/web-backup'" "Creating web-backup config directory"
    run_command "ln -sf '$config_dir/config.conf' '/etc/web-backup/config.conf'" "Creating symbolic link for backward compatibility"
    
    success_msg "File config.conf berhasil dibuat di $config_dir/config.conf"
}

# ==============================================================================
# FUNGSI INSTALASI WAZUH (Dari wazuhinstall.sh)
# ==============================================================================

# Fungsi untuk mendapatkan interface utama
get_main_interface() {
    # Mendapatkan interface default yang terhubung ke internet
    local main_interface=$(ip route | grep default | awk '{print $5}' | head -n1)
    if [ -z "$main_interface" ]; then
        # Fallback: mengambil interface pertama yang aktif (bukan lo)
        main_interface=$(ip -o link show | awk -F': ' '$2 != "lo" {print $2}' | head -n1)
    fi
    echo "$main_interface"
}

# Fungsi untuk mendapatkan gateway
get_default_gateway() {
    local gateway=$(ip route | grep default | awk '{print $3}' | head -n1)
    echo "$gateway"
}

# Fungsi untuk mendapatkan IP yang tersedia
get_available_ip() {
    local interface=$1
    local gateway=$2
    
    # Mendapatkan network prefix dari gateway
    local network_prefix=$(echo "$gateway" | cut -d. -f1-3)
    
    # Mencoba beberapa IP dalam range yang sama dengan gateway
    for i in {10..20}; do
        local test_ip="${network_prefix}.$i"
        if ! ping -c1 -W1 "$test_ip" &>/dev/null; then
            echo "$test_ip"
            return 0
        fi
    done
    
    # Fallback ke IP default jika tidak ada yang tersedia
    echo "${network_prefix}.10"
}

# Fungsi untuk konfigurasi IP Statis
configure_static_ip() {
    local ip=$1
    local interface=$2
    local netmask=$3
    local gateway=$4
    local dns1=$5
    local dns2=$6

    info_msg "Menerapkan konfigurasi IP statis: $ip pada interface $interface"

    # Buat direktori netplan jika belum ada
    mkdir -p /etc/netplan

    # Backup file konfigurasi network yang ada
    if [ -f "/etc/netplan/00-installer-config.yaml" ]; then
        cp /etc/netplan/00-installer-config.yaml /etc/netplan/00-installer-config.yaml.backup
    fi

    # Buat konfigurasi netplan baru dengan format yang benar
    cat > /etc/netplan/00-installer-config.yaml << EOF
network:
  version: 2
  renderer: networkd
  ethernets:
    ${interface}:
      dhcp4: false
      addresses:
        - ${ip}/${netmask}
      routes:
        - to: default
          via: ${gateway}
      nameservers:
        addresses: [${dns1}, ${dns2}]
EOF

    # Set permission yang benar
    chown root:root /etc/netplan/00-installer-config.yaml
    chmod 0600 /etc/netplan/00-installer-config.yaml

    # Generate dan terapkan konfigurasi
    netplan generate

    # Terapkan konfigurasi dengan penanganan error
    if ! netplan apply; then
        warning_msg "Mencoba menerapkan konfigurasi dalam mode debug..."
        netplan --debug apply
    fi

    # Tunggu sebentar untuk interface up
    sleep 5

    # Verifikasi koneksi
    if ping -c 1 ${gateway} > /dev/null 2>&1; then
        success_msg "Konfigurasi IP statis berhasil diterapkan"
        return 0
    else
        error_exit "Gagal menerapkan konfigurasi IP statis"
        if [ -f "/etc/netplan/00-installer-config.yaml.backup" ]; then
            mv /etc/netplan/00-installer-config.yaml.backup /etc/netplan/00-installer-config.yaml
            chmod 0600 /etc/netplan/00-installer-config.yaml
            netplan apply
        fi
        return 1
    fi
}

# Fungsi untuk memeriksa persyaratan sistem Wazuh
check_wazuh_system_requirements() {
    info_msg "Memeriksa persyaratan sistem untuk Wazuh..."
    
    # Periksa RAM
    total_ram=$(free -m | awk '/^Mem:/{print $2}')
    if [ $total_ram -lt 4096 ]; then
        warning_msg "RAM kurang dari 4GB. Wazuh membutuhkan minimal 4GB RAM"
        read -p "Lanjutkan instalasi? (y/n) " -n 1 -r
        echo
        if [[ ! $REPLY =~ ^[Yy]$ ]]; then
            exit 1
        fi
    fi
    
    # Periksa disk space
    free_space=$(df -m / | awk 'NR==2 {print $4}')
    if [ $free_space -lt 10240 ]; then
        warning_msg "Ruang disk kurang dari 20GB. Wazuh membutuhkan minimal 20GB free space"
        read -p "Lanjutkan instalasi? (y/n) " -n 1 -r
        echo
        if [[ ! $REPLY =~ ^[Yy]$ ]]; then
            exit 1
        fi
    fi
}

# Fungsi untuk menangani error Wazuh
handle_wazuh_error() {
    local error_msg="$1"
    error_exit "Wazuh Error: $error_msg"
}

# Fungsi untuk generate perintah instalasi agent Wazuh
generate_wazuh_agent_command() {
    local server_ip=$1
    local WAZUH_VERSION="4.7.5"
    local ARCHITECTURE="amd64"

    info_msg "Membuat generator perintah instalasi Wazuh Agent"
    echo "IP Server Wazuh: $server_ip"

    # Input nama agent
    echo "Masukkan nomor atau nama untuk agent (default: ubuntu-agent):"
    read agent_name
    if [ -z "$agent_name" ]; then
        agent_name="ubuntu-agent"
    fi

    # Generate perintah instalasi
    local install_command="wget https://packages.wazuh.com/${WAZUH_VERSION%.*}/apt/pool/main/w/wazuh-agent/wazuh-agent_${WAZUH_VERSION}-1_${ARCHITECTURE}.deb && sudo WAZUH_MANAGER='${server_ip}' WAZUH_AGENT_GROUP='default' WAZUH_AGENT_NAME='${agent_name}' dpkg -i ./wazuh-agent_${WAZUH_VERSION}-1_${ARCHITECTURE}.deb"

    # Simpan perintah ke file
    cat > /root/install_wazuh_agent.sh << EOF
#!/bin/bash

# Script instalasi Wazuh Agent
# Generated pada: $(date)
# Server: $server_ip
# Agent Name: $agent_name

$install_command

# Start Wazuh Agent service
sudo systemctl daemon-reload
sudo systemctl enable wazuh-agent
sudo systemctl start wazuh-agent

# Check status
sudo systemctl status wazuh-agent
EOF

    chmod +x /root/install_wazuh_agent.sh

    success_msg "Script instalasi agent telah dibuat: /root/install_wazuh_agent.sh"
    echo "Perintah instalasi untuk agent:"
    echo "$install_command"
    echo "Atau gunakan script yang telah dibuat:"
    echo "scp /root/install_wazuh_agent.sh user@agent-ip:~/"
    echo "ssh user@agent-ip 'sudo bash ~/install_wazuh_agent.sh'"

    # Tampilkan ringkasan
    echo "Ringkasan Agent Installation:"
    echo "1. Server IP: $server_ip"
    echo "2. Agent Name: $agent_name"
    echo "3. Wazuh Version: $WAZUH_VERSION"
    echo "4. Architecture: $ARCHITECTURE"
    echo "5. Agent Group: default"
}

# Fungsi untuk instalasi Wazuh
install_wazuh() {
    info_msg "Memulai instalasi Wazuh..."
    
    # Deteksi otomatis konfigurasi jaringan
    info_msg "Mendeteksi konfigurasi jaringan..."

    # Deteksi interface utama
    INTERFACE=$(get_main_interface)
    success_msg "Interface terdeteksi: $INTERFACE"

    # Deteksi gateway
    GATEWAY=$(get_default_gateway)
    if [ -z "$GATEWAY" ]; then
        warning_msg "Tidak dapat mendeteksi gateway. Menggunakan default gateway"
        GATEWAY="192.168.1.1"
    fi
    success_msg "Gateway terdeteksi: $GATEWAY"

    # Set IP statis yang tersedia
    STATIC_IP=$(get_available_ip "$INTERFACE" "$GATEWAY")
    success_msg "IP statis yang akan digunakan: $STATIC_IP"

    # Set konfigurasi default
    NETMASK="24"
    DNS1="8.8.8.8"
    DNS2="8.8.4.4"

    # Periksa persyaratan sistem
    check_wazuh_system_requirements

    # Terapkan konfigurasi IP statis
    info_msg "Menerapkan konfigurasi IP statis..."
    configure_static_ip "$STATIC_IP" "$INTERFACE" "$NETMASK" "$GATEWAY" "$DNS1" "$DNS2"

    # Buat direktori untuk menyimpan file instalasi
    INSTALL_DIR="/root/wazuh-install-files"
    mkdir -p ${INSTALL_DIR}
    cd ${INSTALL_DIR}

    # Download Wazuh installer
    info_msg "Mengunduh Wazuh installer..."
    if ! curl -sO https://packages.wazuh.com/4.7/wazuh-install.sh; then
        handle_wazuh_error "Gagal mengunduh installer Wazuh"
    fi

    chmod +x wazuh-install.sh

    # Membuat config.yml
    cat > config.yml << EOF
nodes:
  indexer:
    - name: node-1
      ip: ${STATIC_IP}
      role: master
  server:
    - name: wazuh-1
      ip: ${STATIC_IP}
  dashboard:
    - name: dashboard
      ip: ${STATIC_IP}
EOF

    # Buat direktori untuk menyimpan kredensial
    CRED_DIR="/root/wazuh-credentials"
    mkdir -p ${CRED_DIR}
    chmod 700 ${CRED_DIR}

    # Menjalankan instalasi dengan penanganan error
    success_msg "Memulai instalasi Wazuh..."

    # Generate config files
    if ! ./wazuh-install.sh --generate-config-files; then
        handle_wazuh_error "Gagal generate config files"
    fi
    success_msg "Konfigurasi berhasil di-generate"

    # Install dan start Wazuh indexer
    if ! ./wazuh-install.sh --wazuh-indexer node-1; then
        handle_wazuh_error "Gagal instalasi wazuh indexer"
    fi
    success_msg "Wazuh indexer berhasil diinstal"

    # Tunggu indexer siap
    info_msg "Menunggu Wazuh indexer siap..."
    sleep 30

    # Start cluster
    if ! ./wazuh-install.sh --start-cluster; then
        handle_wazuh_error "Gagal memulai cluster"
    fi
    success_msg "Cluster berhasil dimulai"

    # Simpan password
    info_msg "Menyimpan kredensial..."
    tar -axf wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt -O > ${CRED_DIR}/wazuh-passwords-full.txt
    chmod 600 ${CRED_DIR}/wazuh-passwords-full.txt

    # Install Wazuh server
    if ! ./wazuh-install.sh --wazuh-server wazuh-1; then
        handle_wazuh_error "Gagal instalasi wazuh server"
    fi
    success_msg "Wazuh server berhasil diinstal"

    # Tunggu server siap
    info_msg "Menunggu Wazuh server siap..."
    sleep 30

    # Install Wazuh dashboard
    if ! ./wazuh-install.sh --wazuh-dashboard dashboard; then
        handle_wazuh_error "Gagal instalasi wazuh dashboard"
    fi
    success_msg "Wazuh dashboard berhasil diinstal"

    # Ekstrak dan simpan password spesifik
    cat ${CRED_DIR}/wazuh-passwords-full.txt | grep -A 1 "admin" > ${CRED_DIR}/admin-passwords.txt
    cat ${CRED_DIR}/wazuh-passwords-full.txt | grep -A 1 "wazuh" > ${CRED_DIR}/wazuh-passwords.txt
    cat ${CRED_DIR}/wazuh-passwords-full.txt | grep -A 1 "kibana" > ${CRED_DIR}/kibana-passwords.txt

    # Buat file rangkuman kredensial
    cat > ${CRED_DIR}/credentials-summary.txt << EOF
Wazuh Credentials Summary
========================
Tanggal Instalasi: $(date)
IP Server: ${STATIC_IP}

Lokasi File Kredensial:
- Password Lengkap: ${CRED_DIR}/wazuh-passwords-full.txt
- Password Admin: ${CRED_DIR}/admin-passwords.txt
- Password Wazuh: ${CRED_DIR}/wazuh-passwords.txt
- Password Kibana: ${CRED_DIR}/kibana-passwords.txt

Akses Dashboard: https://${STATIC_IP}
Default username: admin

Note: 
- Simpan file ini di tempat yang aman
- Ganti password default setelah login pertama
- Backup folder ${CRED_DIR} secara berkala
EOF

    # Set permission untuk file kredensial
    chmod 600 ${CRED_DIR}/*
    chown -R root:root ${CRED_DIR}

    # Tambahkan entri ke /etc/hosts
    echo "${STATIC_IP} node-1 wazuh-1 dashboard" >> /etc/hosts

    # Periksa status layanan
    info_msg "Memeriksa status layanan..."
    services=("wazuh-indexer" "wazuh-manager" "wazuh-dashboard")
    for service in "${services[@]}"; do
        if systemctl is-active --quiet $service; then
            success_msg "Service $service berjalan dengan baik"
        else
            warning_msg "Service $service tidak berjalan"
            systemctl status $service
            info_msg "Mencoba restart service ${service}..."
            systemctl restart $service
            sleep 5
            if systemctl is-active --quiet $service; then
                success_msg "Service $service berhasil direstart"
            else
                warning_msg "Service $service masih bermasalah"
            fi
        fi
    done

    # Simpan informasi konfigurasi
    cat > /root/wazuh-info.txt << EOF
Konfigurasi Wazuh:
=================
IP Address: ${STATIC_IP}
Interface: ${INTERFACE}
Netmask: ${NETMASK}
Gateway: ${GATEWAY}
DNS1: ${DNS1}
DNS2: ${DNS2}

Dashboard URL: https://${STATIC_IP}

Lokasi File Kredensial: ${CRED_DIR}
EOF

    success_msg "Instalasi Wazuh selesai!"
    echo "Anda dapat mengakses dashboard di: https://${STATIC_IP}"
    echo "Kredensial tersimpan di: ${CRED_DIR}"
    echo "Informasi konfigurasi tersimpan di: /root/wazuh-info.txt"

    # Generate script instalasi agent
    info_msg "Membuat script instalasi untuk Wazuh Agent..."
    generate_wazuh_agent_command "${STATIC_IP}"

    success_msg "Proses instalasi dan konfigurasi Wazuh selesai!"
    
    # Return ke direktori asal
    cd "$SCRIPT_DIR"
}

# Mengalihkan stdout dan stderr dari SEMUA perintah berikutnya ke file log,
exec > >(tee -a "$LOG_FILE") 2> >(tee -a "$LOG_FILE" >&2)

# Banner
echo "================================================================="
echo "    SOC UNIFIED INSTALLATION SYSTEM - NIST 800-61r2 FRAMEWORK   "
echo "================================================================="
echo ""

# Menu pilihan instalasi terpadu
echo "Pilih jenis instalasi:"
echo "1. Instalasi Wazuh Server (Single Node)"
echo "2. Instalasi MISP Server"
echo "3. Instalasi Server Monitoring (Backup Repository)"
echo "4. Instalasi Sistem SOC Lengkap (dengan Wazuh Agent + MISP)"
echo "5. Keluar"
echo ""

while true; do
    read -r -p "Masukkan pilihan (1-5): " INSTALL_CHOICE
    case $INSTALL_CHOICE in
        1)
            info_msg "Memilih instalasi Wazuh Server..."
            install_wazuh
            success_msg "Instalasi Wazuh Server selesai!"
            exit 0
            ;;
        2)
            info_msg "Memilih instalasi MISP Server..."
            install_misp
            success_msg "Instalasi MISP Server selesai!"
            exit 0
            ;;
        3)
            info_msg "Memilih instalasi Server Monitoring..."
            install_monitoring_server
            success_msg "Instalasi Server Monitoring selesai!"
            exit 0
            ;;
        4)
            info_msg "Memilih instalasi Sistem SOC Lengkap..."
            break
            ;;
        5)
            info_msg "Keluar dari instalasi."
            exit 0
            ;;
        *)
            warning_msg "Pilihan tidak valid. Silakan pilih 1, 2, 3, 4, atau 5."
            ;;
    esac
done

echo ""
echo "Memulai instalasi Sistem SOC Lengkap..."
echo ""

# ==============================================================================
# MAIN INSTALLATION PROCESS - SOC COMPLETE SYSTEM
# ==============================================================================

# 1. Verifikasi Sistem dan Dependensi Awal
check_root
check_internet
check_os

# 2. Collect user configuration
collect_user_config

# 3. Create config.conf from user input
create_config_file

# 4. Check Python version
check_python

# 5. Install system dependencies
install_system_deps

# 6. Install Python dependencies
install_python_deps

# 7. Create directories
create_directories

# 8. Setup configuration
setup_config

# 9. Setup Wazuh integration
setup_wazuh

# 10. Setup ClamAV
setup_clamav

# 11. Setup YARA
setup_yara

# 12. Create maintenance page
create_maintenance_page

# 13. Test installation
test_installation

# 14. Display final information
display_final_info

# ==============================================================================
# FUNGSI INSTALASI SOC LENGKAP (Dari setup.sh)
# ==============================================================================

# Function to check Python version
check_python() {
    info_msg "Checking Python version..."
    if command -v python3 &> /dev/null; then
        PYTHON_VERSION=$(python3 --version 2>&1 | awk '{print $2}')
        info_msg "Python version: $PYTHON_VERSION"
        
        # Check if version is 3.7 or higher
        if python3 -c "import sys; exit(0 if sys.version_info >= (3, 7) else 1)" 2>/dev/null; then
            success_msg "Python version is compatible (3.7+)"
        else
            error_exit "Python version $PYTHON_VERSION is not compatible. Please install Python 3.7 or higher."
        fi
    else
        error_exit "Python3 is not installed. Please install Python 3.7 or higher."
    fi
}

# Function to install system dependencies
install_system_deps() {
    info_msg "Installing system dependencies..."
    
    if [[ "$OS_TYPE" == "debian" ]]; then
        run_command "apt-get update -y" "Updating package list"
        run_command "apt-get install -y curl wget git unzip tar gzip python3 python3-pip python3-venv build-essential libssl-dev libffi-dev python3-dev" "Installing basic dependencies"
        run_command "apt-get install -y clamav clamav-daemon clamav-freshclam" "Installing ClamAV"
        run_command "apt-get install -y yara" "Installing YARA"
        run_command "apt-get install -y docker.io docker-compose" "Installing Docker and Docker Compose"
        run_command "apt-get install -y mailutils" "Installing mailutils for notifications"
    elif [[ "$OS_TYPE" == "redhat" ]]; then
        run_command "yum update -y" "Updating package list"
        run_command "yum install -y curl wget git unzip tar gzip python3 python3-pip python3-devel gcc openssl-devel libffi-devel" "Installing basic dependencies"
        run_command "yum install -y clamav clamav-update" "Installing ClamAV"
        run_command "yum install -y yara" "Installing YARA"
        run_command "yum install -y docker docker-compose" "Installing Docker and Docker Compose"
        run_command "yum install -y mailx" "Installing mailx for notifications"
    else
        warning_msg "Unknown OS type. Please install dependencies manually."
    fi
    
    success_msg "System dependencies installed successfully"
}

# Function to install Python dependencies
install_python_deps() {
    info_msg "Installing Python dependencies..."
    
    # Create virtual environment
    run_command "python3 -m venv /opt/soc-venv" "Creating Python virtual environment"
    run_command "source /opt/soc-venv/bin/activate && pip install --upgrade pip" "Upgrading pip"
    
    # Install required packages
    run_command "source /opt/soc-venv/bin/activate && pip install requests pyyaml jinja2 pymisp" "Installing Python packages"
    
    success_msg "Python dependencies installed successfully"
}

# Function to create directories
create_directories() {
    info_msg "Creating necessary directories..."
    
    # Create directories from config
    run_command "mkdir -p '$WEB_DIR'" "Creating web directory"
    run_command "mkdir -p '$BACKUP_DIR'" "Creating backup directory"
    run_command "mkdir -p '$QUARANTINE_DIR'" "Creating quarantine directory"
    run_command "mkdir -p '$LOG_DIR'" "Creating log directory"
    
    # Create additional directories
    run_command "mkdir -p /var/log/wazuh/active-response" "Creating Wazuh active response log directory"
    run_command "mkdir -p /etc/soc-config" "Creating SOC config directory"
    
    # Set permissions
    run_command "chown -R $WEB_SERVER_USER:$WEB_SERVER_GROUP '$WEB_DIR'" "Setting web directory ownership"
    run_command "chmod -R 755 '$WEB_DIR'" "Setting web directory permissions"
    
    success_msg "Directories created successfully"
}

# Function to setup configuration
setup_config() {
    info_msg "Setting up configuration..."
    
    # Copy Python scripts to Wazuh active response directory
    run_command "cp '$SCRIPT_DIR/Deteksi-IoC.py' /var/ossec/active-response/bin/" "Copying Deteksi-IoC.py"
    run_command "cp '$SCRIPT_DIR/MISPconvert.py' /var/ossec/active-response/bin/" "Copying MISPconvert.py"
    run_command "chmod +x /var/ossec/active-response/bin/Deteksi-IoC.py" "Setting Deteksi-IoC.py executable"
    run_command "chmod +x /var/ossec/active-response/bin/MISPconvert.py" "Setting MISPconvert.py executable"
    
    success_msg "Configuration setup completed"
}

# Function to setup Wazuh integration
setup_wazuh() {
    info_msg "Setting up Wazuh integration..."
    
    # Install Wazuh Agent if not already installed
    if ! command -v wazuh-agent &> /dev/null; then
        info_msg "Installing Wazuh Agent..."
        
        if [[ "$OS_TYPE" == "debian" ]]; then
            run_command "curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import && chmod 644 /usr/share/keyrings/wazuh.gpg" "Importing Wazuh GPG key"
            run_command "echo 'deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main' | tee /etc/apt/sources.list.d/wazuh.list" "Adding Wazuh repository"
            run_command "apt-get update -y" "Updating package list"
            run_command "apt-get install -y wazuh-agent" "Installing Wazuh Agent"
        elif [[ "$OS_TYPE" == "redhat" ]]; then
            run_command "rpm --import https://packages.wazuh.com/key/GPG-KEY-WAZUH" "Importing Wazuh GPG key"
            run_command "echo -e '[wazuh]\ngpgcheck=1\nenabled=1\nname=EL-\$releasever - Wazuh\nbaseurl=https://packages.wazuh.com/4.x/yum/\ngpgkey=https://packages.wazuh.com/key/GPG-KEY-WAZUH' | tee /etc/yum.repos.d/wazuh.repo" "Adding Wazuh repository"
            run_command "yum install -y wazuh-agent" "Installing Wazuh Agent"
        fi
    else
        info_msg "Wazuh Agent is already installed"
    fi
    
    success_msg "Wazuh integration setup completed"
}

# Function to setup ClamAV
setup_clamav() {
    info_msg "Setting up ClamAV..."
    
    # Update virus definitions
    run_command "freshclam" "Updating ClamAV virus definitions"
    
    # Start and enable ClamAV daemon
    run_command "systemctl enable clamav-daemon" "Enabling ClamAV daemon"
    run_command "systemctl start clamav-daemon" "Starting ClamAV daemon"
    
    success_msg "ClamAV setup completed"
}

# Function to setup YARA
setup_yara() {
    info_msg "Setting up YARA..."
    
    # Create YARA rules directory
    run_command "mkdir -p /var/ossec/etc/rules/yara" "Creating YARA rules directory"
    
    # Create basic YARA rules
    cat > /var/ossec/etc/rules/yara/webshell.yar << 'EOF'
rule Webshell_Detection {
    meta:
        description = "Detect common webshell patterns"
        author = "SOC System"
        date = "2024-01-01"
    
    strings:
        $php_shell = "<?php" nocase
        $eval = "eval(" nocase
        $base64 = "base64_decode" nocase
        $shell_exec = "shell_exec" nocase
        $system = "system(" nocase
        $passthru = "passthru(" nocase
        $exec = "exec(" nocase
    
    condition:
        $php_shell and (any of ($eval, $base64, $shell_exec, $system, $passthru, $exec))
}
EOF
    
    success_msg "YARA setup completed"
}

# Function to create maintenance page
create_maintenance_page() {
    info_msg "Creating maintenance page..."
    
    cat > "$WEB_DIR/maintenance.html" << 'EOF'
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Site Under Maintenance</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            text-align: center;
            padding: 50px;
            background-color: #f5f5f5;
        }
        .container {
            background-color: white;
            padding: 30px;
            border-radius: 10px;
            box-shadow: 0 0 10px rgba(0,0,0,0.1);
            max-width: 600px;
            margin: 0 auto;
        }
        h1 {
            color: #e74c3c;
        }
        .icon {
            font-size: 48px;
            margin-bottom: 20px;
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="icon">🔧</div>
        <h1>Site Under Maintenance</h1>
        <p>We are currently performing maintenance on our website.</p>
        <p>Please check back later. We apologize for any inconvenience.</p>
        <p><small>Maintenance mode activated by SOC Incident Response System</small></p>
    </div>
</body>
</html>
EOF
    
    run_command "chown $WEB_SERVER_USER:$WEB_SERVER_GROUP '$WEB_DIR/maintenance.html'" "Setting maintenance page ownership"
    run_command "chmod 644 '$WEB_DIR/maintenance.html'" "Setting maintenance page permissions"
    
    success_msg "Maintenance page created successfully"
}

# Function to test installation
test_installation() {
    info_msg "Testing installation..."
    
    # Test Python scripts
    if python3 -c "import requests, yaml, jinja2" 2>/dev/null; then
        success_msg "Python dependencies test passed"
    else
        warning_msg "Some Python dependencies may not be properly installed"
    fi
    
    # Test ClamAV
    if command -v clamscan &> /dev/null; then
        success_msg "ClamAV test passed"
    else
        warning_msg "ClamAV may not be properly installed"
    fi
    
    # Test YARA
    if command -v yara &> /dev/null; then
        success_msg "YARA test passed"
    else
        warning_msg "YARA may not be properly installed"
    fi
    
    # Test Wazuh Agent
    if systemctl is-active --quiet wazuh-agent; then
        success_msg "Wazuh Agent test passed"
    else
        warning_msg "Wazuh Agent may not be running"
    fi
    
    success_msg "Installation testing completed"
}

# Function to display final information
display_final_info() {
    echo ""
    echo "================================================================="
    echo "      SOC INCIDENT RESPONSE SYSTEM INSTALLATION COMPLETED       "
    echo "================================================================="
    echo ""
    echo "Installation Summary:"
    echo "---------------------"
    echo "✅ Wazuh Agent: Installed and configured"
    echo "✅ ClamAV: Installed and configured"
    echo "✅ YARA: Installed and configured"
    echo "✅ Python Dependencies: Installed"
    echo "✅ Configuration: Created at /etc/soc-config/config.conf"
    echo "✅ Maintenance Page: Created at $WEB_DIR/maintenance.html"
    echo ""
    echo "Next Steps:"
    echo "-----------"
    echo "1. Configure Wazuh Manager IP in /var/ossec/etc/ossec.conf"
    echo "2. Register this agent with your Wazuh Manager"
    echo "3. Test the system with sample alerts"
    echo "4. Review logs at $LOG_DIR"
    echo ""
    echo "Configuration Files:"
    echo "-------------------"
    echo "• Main Config: /etc/soc-config/config.conf"
    echo "• Wazuh Config: /var/ossec/etc/ossec.conf"
    echo "• Log Directory: $LOG_DIR"
    echo ""
    echo "Log Files:"
    echo "----------"
    echo "• Installation Log: $LOG_FILE"
    echo "• Wazuh Logs: /var/ossec/logs/"
    echo "• Active Response Logs: /var/log/wazuh/active-response/"
    echo ""
    echo "For troubleshooting, check the installation log:"
    echo "tail -f $LOG_FILE"
    echo ""
    echo "================================================================="
    
    # Log completion
    success_msg "SOC Incident Response System installation completed successfully"
    echo "===============================================================================" >> "$LOG_FILE"
    echo "INSTALLATION COMPLETED SUCCESSFULLY at $(date '+%Y-%m-%d %H:%M:%S')" >> "$LOG_FILE"
    echo "===============================================================================" >> "$LOG_FILE"
    
    # Copy log to permanent location
    cp "$LOG_FILE" "$LOG_DIR/installation_completed_${LOG_TIMESTAMP}.log"
}
# ------------------------------------------
info_msg "Memulai verifikasi sistem dan dependensi awal..."

if [ "$(id -u)" -ne 0 ]; then
    error_exit "Script ini harus dijalankan sebagai root atau dengan sudo."
fi

# Periksa distribusi Ubuntu Server 22.04
if ! lsb_release -a 2>/dev/null | grep -q "Ubuntu 22.04"; then
    warning_msg "Sistem ini tidak terdeteksi sebagai Ubuntu 22.04. Proses instalasi akan dilanjutkan namun mungkin ada masalah kompatibilitas."
fi

if ! command -v apt-get &> /dev/null; then
    error_exit "Sistem operasi tidak didukung (hanya Debian/Ubuntu dengan apt-get)."
fi

# Periksa koneksi internet
info_msg "Memeriksa koneksi internet..."
if ! ping -c 1 -W 5 8.8.8.8 &> /dev/null; then
    error_exit "Tidak ada koneksi internet. Pastikan sistem terhubung ke internet."
fi

info_msg "Melakukan update daftar paket (apt-get update)..."
apt-get update -y || warning_msg "Gagal melakukan apt-get update, proses instalasi dilanjutkan."

# Instalasi dependensi dasar dengan versi spesifik
REQUIRED_CMDS=("git" "python3" "curl" "pip3" "rsync" "dos2unix" "wget" "unzip" "ufw" "fail2ban")
for cmd in "${REQUIRED_CMDS[@]}"; do
    if ! command -v "$cmd" &> /dev/null; then
        info_msg "$cmd tidak ditemukan. Mencoba menginstal..."
        if [[ "$cmd" == "pip3" ]]; then
            apt-get install -y python3-pip || error_exit "Gagal menginstal python3-pip."
        elif [[ "$cmd" == "python3" ]]; then
            apt-get install -y python3 python3-venv python3-pip || error_exit "Gagal menginstal python3."
        else
            apt-get install -y "$cmd" || error_exit "Gagal menginstal $cmd."
        fi
        success_msg "$cmd berhasil diinstal."
    else
        info_msg "$cmd sudah terinstal."
    fi
done

# Konfigurasi UFW (Uncomplicated Firewall)
info_msg "Mengkonfigurasi firewall (UFW)..."
ufw default deny incoming
ufw default allow outgoing
ufw allow ssh
ufw allow http
ufw allow https
ufw --force enable || warning_msg "Gagal mengaktifkan UFW."

# Konfigurasi Fail2ban
info_msg "Mengkonfigurasi Fail2ban..."
if [ -f /etc/fail2ban/jail.local ]; then
    cp /etc/fail2ban/jail.local /etc/fail2ban/jail.local.backup.$(date +%Y%m%d_%H%M%S)
fi

cat > /etc/fail2ban/jail.local << EOF
[DEFAULT]
bantime = 3600
findtime = 600
maxretry = 3

[sshd]
enabled = true
port = ssh
filter = sshd
logpath = /var/log/auth.log
maxretry = 3
bantime = 3600

[apache]
enabled = true
port = http,https
filter = apache-auth
logpath = /var/log/apache2/error.log
maxretry = 3
bantime = 3600
EOF

systemctl restart fail2ban || warning_msg "Gagal restart Fail2ban."

# Instalasi Apache2 web server
if ! command -v apache2 &> /dev/null; then
    info_msg "Apache2 tidak ditemukan. Menginstal Apache2..."
    apt-get install -y apache2 || error_exit "Gagal menginstal Apache2."
    systemctl enable apache2
    systemctl start apache2
    success_msg "Apache2 berhasil diinstal dan diaktifkan."
else
    info_msg "Apache2 sudah terinstal."
    systemctl enable apache2 2>/dev/null || true
    systemctl restart apache2 || warning_msg "Gagal restart Apache2."
fi

# 2. Instalasi dan Konfigurasi Wazuh Agent
# -----------------------------------------
info_msg "Memulai instalasi dan konfigurasi Wazuh Agent..."

# Tambahkan GPG key dan repository Wazuh
if [ ! -f /usr/share/keyrings/wazuh.gpg ]; then
    info_msg "Menambahkan GPG key Wazuh..."
    curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import
    chmod 644 /usr/share/keyrings/wazuh.gpg
fi

if [ ! -f /etc/apt/sources.list.d/wazuh.list ]; then
    echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" | tee /etc/apt/sources.list.d/wazuh.list
    apt-get update -y || warning_msg "Gagal update setelah menambah repo Wazuh."
fi

# Instalasi Wazuh Agent
# GANTI VERSI DI BAWAH INI SESUAI DENGAN VERSI WAZUH MANAGER ANDA
WAZUH_AGENT_VERSION="4.7.5-1"
if ! command -v /var/ossec/bin/wazuh-control &> /dev/null; then
    info_msg "Menginstal Wazuh Agent versi spesifik: $WAZUH_AGENT_VERSION..."
    apt-get install -y wazuh-agent=$WAZUH_AGENT_VERSION || error_exit "Gagal menginstal Wazuh Agent versi $WAZUH_AGENT_VERSION. Pastikan versi tersedia di repository."
    success_msg "Wazuh Agent versi $WAZUH_AGENT_VERSION berhasil diinstal."
else
    info_msg "Wazuh Agent sudah terinstal."
fi

# 3. Instalasi YARA
# -----------------
info_msg "Memulai instalasi YARA..."
if ! command -v yara &> /dev/null; then
    apt-get install -y yara python3-yara || error_exit "Gagal menginstal YARA."
    success_msg "YARA berhasil diinstal."
else
    info_msg "YARA sudah terinstal."
fi

# 4. Instalasi ClamAV
# -------------------
info_msg "Memulai instalasi ClamAV..."
if ! command -v clamscan &> /dev/null; then
    apt-get install -y clamav clamav-daemon python3-pyclamd || error_exit "Gagal menginstal ClamAV."
    
    # Update database virus ClamAV
    info_msg "Memperbarui database virus ClamAV..."
    systemctl stop clamav-freshclam
    freshclam || warning_msg "Gagal update database ClamAV, akan dicoba lagi nanti."
    systemctl start clamav-freshclam
    systemctl enable clamav-freshclam
    
    # Start ClamAV daemon
    systemctl enable clamav-daemon
    systemctl start clamav-daemon
    success_msg "ClamAV berhasil diinstal dan dikonfigurasi."
else
    info_msg "ClamAV sudah terinstal."
    systemctl enable clamav-daemon clamav-freshclam 2>/dev/null || true
    systemctl restart clamav-daemon clamav-freshclam || warning_msg "Gagal restart services ClamAV."
fi

# Instalasi dependensi Python tambahan
info_msg "Menginstal dependensi Python untuk sistem SOC..."
pip3 install --upgrade pip
pip3 install GitPython requests python-magic yara-python pyclamd || warning_msg "Beberapa library Python mungkin gagal diinstal."

# 5. Pengumpulan Informasi Konfigurasi
# -------------------------------------
info_msg "Memulai pengumpulan informasi konfigurasi sistem SOC..."
SOC_CONFIG_DIR="/etc/soc-config"
mkdir -p "$SOC_CONFIG_DIR" || error_exit "Gagal membuat direktori konfigurasi $SOC_CONFIG_DIR"

# Konfigurasi Direktori Web & Apache
read -r -p "Masukkan path direktori web server (default: /var/www/html): " WEB_DIR
WEB_DIR=${WEB_DIR:-/var/www/html}
if [[ ! -d "$WEB_DIR" ]]; then
    mkdir -p "$WEB_DIR" || error_exit "Gagal membuat direktori $WEB_DIR."
    info_msg "Direktori $WEB_DIR telah dibuat."
fi

WEB_SERVER_USER="www-data"
WEB_SERVER_GROUP="www-data"

# Verifikasi user dan group web server
id "$WEB_SERVER_USER" &>/dev/null || error_exit "Pengguna web server '$WEB_SERVER_USER' tidak ditemukan."
getent group "$WEB_SERVER_GROUP" &>/dev/null || error_exit "Grup web server '$WEB_SERVER_GROUP' tidak ditemukan."

# Konfigurasi Server Monitoring (Wazuh Manager)
while true; do
    read -r -p "Masukkan IP Wazuh Manager (default: 192.168.1.10): " WAZUH_MANAGER_IP
    WAZUH_MANAGER_IP=${WAZUH_MANAGER_IP:-192.168.1.10}
    if validate_ip "$WAZUH_MANAGER_IP"; then
        break
    else
        warning_msg "IP address tidak valid. Silakan coba lagi."
    fi
done

read -r -p "Masukkan Username SSH di Server Monitoring (default: wazuh): " MONITOR_USER
MONITOR_USER=${MONITOR_USER:-wazuh}

read -r -p "Masukkan Path Direktori Backup Git di Server Monitoring (default: /var/backup/web): " REMOTE_GIT_BACKUP_PATH
REMOTE_GIT_BACKUP_PATH=${REMOTE_GIT_BACKUP_PATH:-/var/backup/web}

# Konfigurasi direktori dinamis untuk backup
info_msg "Konfigurasi direktori dinamis untuk backup..."
ENABLE_DYNAMIC_BACKUP="y"
BACKUP_DYNAMIC="true"

LOCAL_DYNAMIC_STAGING_DIR="/var/soc-backup/staging"
mkdir -p "$LOCAL_DYNAMIC_STAGING_DIR" || error_exit "Gagal membuat direktori $LOCAL_DYNAMIC_STAGING_DIR"
chmod 750 "$LOCAL_DYNAMIC_STAGING_DIR" || warning_msg "Gagal mengatur permission direktori staging."

REMOTE_DYNAMIC_BACKUP_PATH="${REMOTE_GIT_BACKUP_PATH}/dynamic"

LOCAL_DYNAMIC_RESTORE_CACHE_DIR="/var/soc-backup/restore-cache"
mkdir -p "$LOCAL_DYNAMIC_RESTORE_CACHE_DIR" || error_exit "Gagal membuat direktori $LOCAL_DYNAMIC_RESTORE_CACHE_DIR"
chmod 750 "$LOCAL_DYNAMIC_RESTORE_CACHE_DIR" || warning_msg "Gagal mengatur permission direktori restore cache."

# Direktori untuk eradication (Karantina, YARA, ClamAV)
info_msg "Konfigurasi direktori untuk Eradication..."
QUARANTINE_DIR="/var/soc-quarantine"
mkdir -p "$QUARANTINE_DIR" || error_exit "Gagal membuat direktori $QUARANTINE_DIR"
chmod 750 "$QUARANTINE_DIR" || warning_msg "Gagal mengatur permission direktori karantina."

YARA_RULES_DIR="/var/ossec/etc/rules/yara"
mkdir -p "$YARA_RULES_DIR" || warning_msg "Gagal membuat direktori YARA rules"
chmod 750 "$YARA_RULES_DIR" || warning_msg "Gagal mengatur permission direktori YARA rules."

CLAMD_SOCKET="/var/run/clamav/clamd.ctl"

# Konfigurasi Rule IDs Wazuh untuk Containment
DEFACE_RULE_IDS="550,554,5501,5502,5503,5504,100001,100002"
ATTACK_RULE_IDS="5710,5712,5715,5760,100003,100004"

# Konfigurasi pengguna Wazuh
WAZUH_USER="wazuh"
WAZUH_GROUP="wazuh"
SHARED_AR_GROUP="soc-operators"

# Buat grup shared untuk Active Response
if ! getent group "$SHARED_AR_GROUP" &>/dev/null; then
    groupadd "$SHARED_AR_GROUP" || warning_msg "Gagal membuat grup $SHARED_AR_GROUP."
    success_msg "Grup $SHARED_AR_GROUP berhasil dibuat."
fi

# Tambahkan user wazuh ke grup shared (jika user wazuh ada)
if id "$WAZUH_USER" &>/dev/null; then
    usermod -a -G "$SHARED_AR_GROUP" "$WAZUH_USER" || warning_msg "Gagal menambahkan $WAZUH_USER ke grup $SHARED_AR_GROUP."
fi

# Tambahkan user web server ke grup shared
usermod -a -G "$SHARED_AR_GROUP" "$WEB_SERVER_USER" || warning_msg "Gagal menambahkan $WEB_SERVER_USER ke grup $SHARED_AR_GROUP."

# Konfigurasi Integrasi MISP (CTI) - default enabled
MISP_ENABLED="true"
MISP_URL="https://192.168.28.135"
MISP_KEY="XweOnEWOtWFmIbW585H2m03R3SIZRmIKxrza73WB"
MISP_VERIFY_CERT="false"

# Password untuk backup dan restore
info_msg "Mengatur password untuk backup dan restore..."
while true; do
    read -s -p "Masukkan password untuk backup dan restore (minimal 12 karakter): " BACKUP_PASSWORD
    echo
    if [ ${#BACKUP_PASSWORD} -ge 12 ]; then
        break
    else
        warning_msg "Password harus minimal 12 karakter. Silakan coba lagi."
    fi
done

ENCODED_PASSWORD=$(echo -n "$BACKUP_PASSWORD" | base64)

info_msg "Password default untuk sistem: $BACKUP_PASSWORD"
warning_msg "Pastikan untuk mengubah password ini setelah instalasi selesai."

# Path Kunci SSH akan diatur di bagian 11 dan disimpan di sini
SSH_IDENTITY_FILE_PATH=""

# 6. Konfigurasi Wazuh Agent
# --------------------------
info_msg "Mengkonfigurasi Wazuh Agent untuk terhubung ke Wazuh Manager..."

# Backup konfigurasi Wazuh yang ada
if [ -f /var/ossec/etc/ossec.conf ]; then
    cp /var/ossec/etc/ossec.conf /var/ossec/etc/ossec.conf.backup.$(date +%Y%m%d_%H%M%S)
fi

# Konfigurasi dasar ossec.conf
cat > /var/ossec/etc/ossec.conf << EOF
<ossec_config>
  <client>
    <server>
      <address>$WAZUH_MANAGER_IP</address>
      <port>1514</port>
      <protocol>tcp</protocol>
    </server>
    <crypto_method>aes</crypto_method>
    <notify_time>30</notify_time>
    <time-reconnect>60</time-reconnect>
    <auto_restart>yes</auto_restart>
  </client>

  <client_buffer>
    <disabled>no</disabled>
    <queue_size>5000</queue_size>
    <events_per_second>500</events_per_second>
  </client_buffer>

  <logging>
    <log_format>plain</log_format>
  </logging>

  <rootcheck>
    <disabled>no</disabled>
    <check_files>yes</check_files>
    <check_trojans>yes</check_trojans>
    <check_dev>yes</check_dev>
    <check_sys>yes</check_sys>
    <check_pids>yes</check_pids>
    <check_ports>yes</check_ports>
    <check_if>yes</check_if>
    <frequency>43200</frequency>
    <rootkit_files>/var/ossec/etc/rootcheck/rootkit_files.txt</rootkit_files>
    <rootkit_trojans>/var/ossec/etc/rootcheck/rootkit_trojans.txt</rootkit_trojans>
    <system_audit>/var/ossec/etc/rootcheck/system_audit_rcl.txt</system_audit>
    <system_audit>/var/ossec/etc/rootcheck/system_audit_ssh.txt</system_audit>
    <system_audit>/var/ossec/etc/rootcheck/cis_debian_linux_rcl.txt</system_audit>
  </rootcheck>

  <wodle name="cis-cat">
    <disabled>yes</disabled>
    <timeout>1800</timeout>
    <interval>1d</interval>
    <scan-on-start>yes</scan-on-start>
  </wodle>

  <wodle name="osquery">
    <disabled>yes</disabled>
    <run_daemon>yes</run_daemon>
    <log_path>/var/log/osquery/osqueryd.results.log</log_path>
    <config_path>/etc/osquery/osquery.conf</config_path>
    <add_labels>yes</add_labels>
  </wodle>

  <wodle name="syscollector">
    <disabled>no</disabled>
    <interval>1h</interval>
    <scan_on_start>yes</scan_on_start>
    <hardware>yes</hardware>
    <os>yes</os>
    <network>yes</network>
    <packages>yes</packages>
    <ports all="no">yes</ports>
    <processes>yes</processes>
  </wodle>

  <sca>
    <enabled>yes</enabled>
    <scan_on_start>yes</scan_on_start>
    <interval>12h</interval>
    <skip_nfs>yes</skip_nfs>
  </sca>

  <vulnerability-detector>
    <enabled>no</enabled>
    <interval>5m</interval>
    <ignore_time>6h</ignore_time>
    <run_on_start>yes</run_on_start>
    <provider name="canonical">
      <enabled>yes</enabled>
      <os>trusty</os>
      <os>xenial</os>
      <os>bionic</os>
      <os>focal</os>
      <os>jammy</os>
      <update_interval>1h</update_interval>
    </provider>
  </vulnerability-detector>

  <!-- File Integrity Monitoring for web directory -->
  <syscheck>
    <disabled>no</disabled>
    <frequency>300</frequency>
    <scan_on_start>yes</scan_on_start>
    
    <!-- Monitor web directory -->
    <directories whodata="yes" report_changes="yes" check_all="yes">$WEB_DIR</directories>
    
    <!-- Monitor system directories -->
    <directories check_all="yes">/etc,/usr/bin,/usr/sbin</directories>
    <directories check_all="yes">/bin,/sbin,/boot</directories>
    
    <!-- Monitor log directories -->
    <directories check_all="yes">/var/log</directories>

    <!-- Ignore common temporary files -->
    <ignore>/etc/mtab</ignore>
    <ignore>/etc/hosts.deny</ignore>
    <ignore>/etc/mail/statistics</ignore>
    <ignore>/etc/random-seed</ignore>
    <ignore>/etc/random.seed</ignore>
    <ignore>/etc/adjtime</ignore>
    <ignore>/etc/httpd/logs</ignore>
    <ignore>/etc/utmpx</ignore>
    <ignore>/etc/wtmpx</ignore>
    <ignore>/etc/cups/certs</ignore>
    <ignore>/etc/dumpdates</ignore>
    <ignore>/etc/svc/volatile</ignore>

    <nodiff>/etc/ssl/private.key</nodiff>

    <skip_nfs>yes</skip_nfs>
    <skip_dev>yes</skip_dev>
    <skip_proc>yes</skip_proc>
    <skip_sys>yes</skip_sys>

    <process_priority>10</process_priority>
    <max_eps>50</max_eps>
    <sync_enabled>yes</sync_enabled>
    <sync_interval>5m</sync_interval>
    <sync_max_interval>1h</sync_max_interval>
  </syscheck>

  <!-- Log analysis -->
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/auth.log</location>
  </localfile>

  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/syslog</location>
  </localfile>

  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/dpkg.log</location>
  </localfile>

  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/kern.log</location>
  </localfile>

  <!-- Apache logs -->
  <localfile>
    <log_format>apache</log_format>
    <location>/var/log/apache2/error.log</location>
  </localfile>

  <localfile>
    <log_format>apache</log_format>
    <location>/var/log/apache2/access.log</location>
  </localfile>

  <!-- SOC System logs -->
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/wazuh/active-response/containment.log</location>
  </localfile>

  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/wazuh/active-response/eradication.log</location>
  </localfile>

  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/wazuh/active-response/restore_auto.log</location>
  </localfile>

  <!-- Active Response Commands -->
  <command>
    <name>soc_containment</name>
    <executable>containment.py</executable>
    <timeout_allowed>yes</timeout_allowed>
  </command>

  <command>
    <name>soc_eradication</name>
    <executable>eradication.py</executable>
    <timeout_allowed>yes</timeout_allowed>
  </command>

  <command>
    <name>soc_restore</name>
    <executable>restore_auto.py</executable>
    <timeout_allowed>yes</timeout_allowed>
  </command>

  <!-- Active Response Rules -->
  <active-response>
    <command>soc_containment</command>
    <location>local</location>
    <rules_id>550,554,5501,5502,5503,5504,100001,100002</rules_id>
  </active-response>

  <active-response>
    <command>soc_eradication</command>
    <location>local</location>
    <rules_id>5710,5712,5715,5760,100003,100004</rules_id>
  </active-response>

  <active-response>
    <command>soc_restore</command>
    <location>local</location>
    <rules_id>550,554,5501,5502,5503,5504,100001,100002</rules_id>
  </active-response>

</ossec_config>
EOF

success_msg "Konfigurasi Wazuh Agent berhasil dibuat."

# Membuat direktori untuk Active Response scripts
mkdir -p /var/ossec/active-response/bin
mkdir -p /var/log/wazuh/active-response
chown -R "$WAZUH_USER:$WAZUH_GROUP" /var/log/wazuh 2>/dev/null || true

# 7. Download dan Setup YARA Rules
# ---------------------------------
info_msg "Mengunduh dan mengatur YARA rules untuk deteksi malware..."

# Membuat custom YARA rule untuk deteksi defacement
cat > "$YARA_RULES_DIR/custom_defacement.yar" << 'EOF'
rule Defacement_Indicators
{
    meta:
        description = "Deteksi indikator defacement pada file web"
        author = "SOC System"
        date = "2024-01-01"
        
    strings:
        $deface1 = "hacked by" nocase
        $deface2 = "defaced by" nocase
        $deface3 = "owned by" nocase
        $deface4 = "pwned by" nocase
        $deface5 = "r00ted by" nocase
        $deface6 = "cracked by" nocase
        $suspicious1 = "eval(base64_decode" nocase
        $suspicious2 = "system(" nocase
        $suspicious3 = "shell_exec(" nocase
        $suspicious4 = "passthru(" nocase
        $suspicious5 = "exec(" nocase
        $webshell1 = "FilesMan" nocase
        $webshell2 = "c99shell" nocase
        $webshell3 = "r57shell" nocase
        $webshell4 = "webshell" nocase
        
    condition:
        any of them
}

rule PHP_Webshell_Generic
{
    meta:
        description = "Generic PHP webshell detection"
        author = "SOC System"
        
    strings:
        $php = "<?php"
        $eval = "eval("
        $base64 = "base64_decode"
        $system = /system\s*\(/
        $exec = /exec\s*\(/
        $shell = /shell_exec\s*\(/
        $passthru = /passthru\s*\(/
        
    condition:
        $php and ($eval or ($base64 and (any of ($system, $exec, $shell, $passthru))))
}
EOF

chown -R "$WAZUH_USER:$WAZUH_GROUP" "$YARA_RULES_DIR" 2>/dev/null || true
chmod -R 644 "$YARA_RULES_DIR"/*.yar 2>/dev/null || true

success_msg "YARA rules berhasil diunduh dan dikonfigurasi."

# 8. Membuat File Konfigurasi /etc/soc-config/config.conf
# --------------------------------------------------------
info_msg "Membuat file konfigurasi $SOC_CONFIG_DIR/config.conf..."

# Inisialisasi variabel untuk pattern eradication
ERADICATION_SUSPICIOUS_PATTERNS="(?i)(eval\s*\(base64_decode\s*\())|\
(?i)(passthru\s*\())|\
(?i)(shell_exec\s*\())|\
(?i)(system\s*\())|\
(?i)(exec\s*\())|\
(?i)(preg_replace\s*\(.*\/e\s*\))|\
(?i)(FilesMan|phpfm|P\.A\.S\.|\bWebShell\b|r57shell|c99shell)|\
(?i)(document\.write\s*\(\s*unescape\s*\())|\
(?i)(<iframe\s*src\s*=\s*[\"']javascript:)|\
(?i)(fsockopen|pfsockopen)\s*\("

# 9. Membuat dan Menyesuaikan Skrip Lokal (soc-backup-dynamic)
# -------------------------------------------------------------
info_msg "Membuat skrip /usr/local/bin/soc-backup-dynamic..."

cat > "/usr/local/bin/soc-backup-dynamic" << 'BACKUP_DYNAMIC_SCRIPT_EOF'
#!/bin/bash
# SOC Dynamic Backup Script
# Backup file dinamis ke server monitoring
set -euo pipefail

CONFIG_FILE="/etc/soc-config/config.conf"
if [ ! -f "$CONFIG_FILE" ]; then
    echo "$(date '+%Y-%m-%d %H:%M:%S') - [ERROR] File konfigurasi '$CONFIG_FILE' tidak ditemukan." >&2
    exit 1
fi

# shellcheck source=/dev/null
source "$CONFIG_FILE"

# Verifikasi variabel yang dibutuhkan
REQUIRED_VARS=("WEB_DIR" "LOCAL_DYNAMIC_STAGING_DIR" "DYNAMIC_DIRS")
for var in "${REQUIRED_VARS[@]}"; do
    if [ -z "${!var+x}" ] || [ -z "${!var}" ]; then
        echo "$(date '+%Y-%m-%d %H:%M:%S') - [ERROR] Variabel '$var' tidak ditemukan atau kosong di '$CONFIG_FILE'." >&2
        exit 1
    fi
done

if [ "$BACKUP_DYNAMIC" != "true" ]; then
    echo "$(date '+%Y-%m-%d %H:%M:%S') - [INFO] Backup dinamis tidak diaktifkan." >&2
    exit 0
fi

# Membuat arsip untuk setiap direktori dinamis
cd "$WEB_DIR" || exit 1
TIMESTAMP=$(date '+%Y%m%d_%H%M%S')

for dir in "${DYNAMIC_DIRS[@]}"; do
    if [ -d "$dir" ]; then
        ARCHIVE_NAME="dynamic_${dir}_${TIMESTAMP}.tar.gz"
        ARCHIVE_PATH="$LOCAL_DYNAMIC_STAGING_DIR/$ARCHIVE_NAME"
        
        echo "$(date '+%Y-%m-%d %H:%M:%S') - [INFO] Membuat arsip untuk direktori '$dir'..."
        if tar -czf "$ARCHIVE_PATH" "$dir" 2>/dev/null; then
            echo "$(date '+%Y-%m-%d %H:%M:%S') - [SUCCESS] Arsip '$ARCHIVE_NAME' berhasil dibuat."
        else
            echo "$(date '+%Y-%m-%d %H:%M:%S') - [WARNING] Gagal membuat arsip untuk direktori '$dir'." >&2
        fi
    else
        echo "$(date '+%Y-%m-%d %H:%M:%S') - [WARNING] Direktori dinamis '$dir' tidak ditemukan di '$WEB_DIR'." >&2
    fi
done

echo "$(date '+%Y-%m-%d %H:%M:%S') - [INFO] Backup dinamis selesai."
BACKUP_DYNAMIC_SCRIPT_EOF

chmod +x "/usr/local/bin/soc-backup-dynamic"
success_msg "Skrip /usr/local/bin/soc-backup-dynamic berhasil dibuat."

# Verifikasi variabel penting setelah pengumpulan input dan sebelum penggunaan utama
CRITICAL_VARS=("WEB_DIR" "WAZUH_MANAGER_IP" "MONITOR_USER" "REMOTE_GIT_BACKUP_PATH")
for var_check in "${CRITICAL_VARS[@]}"; do
    if [ -z "${!var_check+x}" ] || [ -z "${!var_check}" ]; then
        error_exit "Variabel kritis '$var_check' tidak ditemukan atau kosong. Periksa konfigurasi."
    fi
done

# 10. Pengaturan Git di Direktori Web Server
# -------------------------------------------
info_msg "Memulai pengaturan Git di direktori web: $WEB_DIR..."

cd "$WEB_DIR" || error_exit "Gagal masuk ke direktori $WEB_DIR"

# Inisialisasi repository Git jika belum ada
if [ ! -d ".git" ]; then
    info_msg "Menginisialisasi repository Git di $WEB_DIR..."
    git init || error_exit "Gagal menginisialisasi repository Git."
    success_msg "Repository Git berhasil diinisialisasi."
else
    info_msg "Repository Git sudah ada di $WEB_DIR."
fi

# Konfigurasi Git user (diperlukan untuk commit)
read -r -p "Masukkan nama untuk Git commits (default: SOC System): " GIT_USER_NAME
GIT_USER_NAME=${GIT_USER_NAME:-"SOC System"}

read -r -p "Masukkan email untuk Git commits (default: soc@localhost): " GIT_USER_EMAIL
GIT_USER_EMAIL=${GIT_USER_EMAIL:-"soc@localhost"}

git config --local user.name "$GIT_USER_NAME"
git config --local user.email "$GIT_USER_EMAIL"
success_msg "Konfigurasi Git user berhasil: $GIT_USER_NAME <$GIT_USER_EMAIL>"

# Membuat .gitignore yang sesuai untuk web server
cat > ".gitignore" << 'GITIGNORE_EOF'
# Log files
*.log
logs/
log/

# Temporary files
*.tmp
*.temp
.tmp/
.temp/

# Cache directories
cache/
.cache/

# Upload directories (comment out if you want to track uploads)
uploads/
upload/

# Session files
sessions/
.sessions/

# Configuration files with sensitive data
config.php
.env
.env.*

# OS generated files
.DS_Store
.DS_Store?
._*
.Spotlight-V100
.Trashes
ehthumbs.db
Thumbs.db

# IDE files
.vscode/
.idea/
*.swp
*.swo
*~

# Backup files
*.bak
*.backup
GITIGNORE_EOF

# Menambahkan maintenance.html (halaman maintenance)
cat > "maintenance.html" << 'MAINTENANCE_EOF'
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Maintenance Mode - Sistem dalam Pemeliharaan</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            margin: 0;
            padding: 0;
            height: 100vh;
            display: flex;
            justify-content: center;
            align-items: center;
            color: white;
        }
        .container {
            text-align: center;
            padding: 40px;
            background: rgba(255, 255, 255, 0.1);
            border-radius: 20px;
            backdrop-filter: blur(10px);
            box-shadow: 0 8px 32px 0 rgba(31, 38, 135, 0.37);
        }
        h1 {
            font-size: 2.5em;
            margin-bottom: 20px;
            color: #fff;
            text-shadow: 2px 2px 4px rgba(0,0,0,0.3);
        }
        p {
            font-size: 1.2em;
            margin-bottom: 15px;
            color: #f0f0f0;
        }
        .icon {
            font-size: 4em;
            margin-bottom: 20px;
            opacity: 0.8;
        }
        .security-notice {
            background: rgba(255, 165, 0, 0.2);
            padding: 15px;
            border-radius: 10px;
            margin-top: 20px;
            border-left: 4px solid #FFA500;
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="icon">🔧</div>
        <h1>Sistem dalam Mode Pemeliharaan</h1>
        <p>Website ini sedang dalam mode maintenance untuk alasan keamanan.</p>
        <p>Kami sedang melakukan pemeriksaan dan perbaikan sistem.</p>
        <div class="security-notice">
            <p><strong>Security Operations Center (SOC)</strong></p>
            <p>Sistem keamanan aktif dan memantau semua aktivitas.</p>
        </div>
        <p>Silakan kembali beberapa saat lagi.</p>
        <p>Terima kasih atas pengertian Anda.</p>
    </div>
</body>
</html>
MAINTENANCE_EOF

# Mengatur kepemilikan file
chown "$WEB_SERVER_USER:$WEB_SERVER_GROUP" "maintenance.html" .gitignore

# Melakukan initial commit
git add .
if git commit -m "Initial SOC setup commit"; then
    success_msg "Initial commit berhasil."
else
    info_msg "Tidak ada perubahan untuk di-commit (mungkin sudah ada commit sebelumnya)."
fi

# Mengatur remote untuk backup (akan dikonfigurasi nanti setelah SSH key)
info_msg "Remote Git akan dikonfigurasi setelah setup SSH key."

# 11. Pengaturan Grup dan Izin untuk Integrasi Wazuh Active Response
# -------------------------------------------------------------------
info_msg "Mengatur izin dan grup untuk integrasi SOC..."

# Mengatur izin direktori web agar dapat diakses oleh grup shared
chgrp -R "$SHARED_AR_GROUP" "$WEB_DIR" || warning_msg "Gagal mengubah grup direktori web."
chmod -R g+rw "$WEB_DIR" || warning_msg "Gagal mengubah izin direktori web."
chmod g+s "$WEB_DIR" || warning_msg "Gagal mengatur SGID pada direktori web."

# Mengatur izin direktori SOC
chgrp -R "$SHARED_AR_GROUP" "$SOC_CONFIG_DIR" "$LOCAL_DYNAMIC_STAGING_DIR" "$LOCAL_DYNAMIC_RESTORE_CACHE_DIR" "$QUARANTINE_DIR" 2>/dev/null || true
chmod -R g+rw "$LOCAL_DYNAMIC_STAGING_DIR" "$LOCAL_DYNAMIC_RESTORE_CACHE_DIR" "$QUARANTINE_DIR" 2>/dev/null || true

success_msg "Pengaturan grup dan izin selesai."

# 12. Pengaturan Cron Job untuk Backup Otomatis
# ----------------------------------------------
info_msg "Pengaturan Backup Otomatis (Cron Job)..."

# Membuat cron job untuk backup reguler
CRON_BACKUP_CMD="/usr/local/bin/soc-backup >> /var/log/soc-backup.log 2>&1"
CRON_DYNAMIC_CMD="/usr/local/bin/soc-backup-dynamic >> /var/log/soc-backup-dynamic.log 2>&1"

# Cek apakah cron job sudah ada
if ! crontab -l 2>/dev/null | grep -q "soc-backup"; then
    info_msg "Menambahkan cron job untuk backup otomatis..."
    (crontab -l 2>/dev/null; echo "# SOC Backup Otomatis") | crontab -
    (crontab -l 2>/dev/null; echo "0 */6 * * * $CRON_BACKUP_CMD") | crontab -
    (crontab -l 2>/dev/null; echo "30 */2 * * * $CRON_DYNAMIC_CMD") | crontab -
    success_msg "Cron job backup berhasil ditambahkan (setiap 6 jam untuk backup utama, setiap 2 jam untuk backup dinamis)."
else
    info_msg "Cron job backup sudah ada."
fi

# 13. Otomatisasi Penuh Konfigurasi SSH ke Server Monitoring (Direktori Dinamis)
# ---------------------------------------------------------------------------------
info_msg "Konfigurasi Kunci SSH untuk koneksi ke server monitoring ($MONITOR_USER@$WAZUH_MANAGER_IP)..."

SSH_KEY_NAME="id_rsa_soc_backup"
SSH_IDENTITY_FILE_PATH="/root/.ssh/$SSH_KEY_NAME"

mkdir -p "/root/.ssh"
chmod 700 "/root/.ssh"

if [ ! -f "$SSH_IDENTITY_FILE_PATH" ]; then
    info_msg "Membuat SSH key pair untuk backup..."
    ssh-keygen -t rsa -b 4096 -f "$SSH_IDENTITY_FILE_PATH" -N "" -C "soc-backup@$(hostname)"
    success_msg "SSH key pair berhasil dibuat: $SSH_IDENTITY_FILE_PATH"
else
    info_msg "SSH key sudah ada: $SSH_IDENTITY_FILE_PATH"
fi

CONTROL_PATH="/tmp/ssh_soc_control_$$"

info_msg "Memulai koneksi master SSH. Anda akan diminta password untuk '$MONITOR_USER' SATU KALI."

ssh -M -S "$CONTROL_PATH" -o ControlPersist=60s "$MONITOR_USER@$WAZUH_MANAGER_IP" -Nf
if [ $? -ne 0 ]; then
    error_exit "Gagal membuat koneksi master SSH. Periksa koneksi, nama pengguna, atau password."
fi
success_msg "Koneksi master SSH berhasil dibuat."


# --- PERUBAHAN DINAMIS ---
# Langkah 1: Membangun dan mengeksekusi script persiapan di remote server secara dinamis

info_msg "Mempersiapkan direktori, kepemilikan, dan Git di server monitoring..."

# 'printf %q' adalah cara yang aman untuk meng-quote variabel agar dapat digunakan
# di shell lain tanpa risiko command injection.
REMOTE_PATH_QUOTED=$(printf '%q' "$REMOTE_GIT_BACKUP_PATH")
REMOTE_USER_QUOTED=$(printf '%q' "$MONITOR_USER")

# Membangun blok perintah sebagai satu string untuk dikirim ke remote server.
REMOTE_SCRIPT="
echo \"[REMOTE] Path backup yang akan disiapkan: ${REMOTE_PATH_QUOTED}\";
echo \"[REMOTE] Membuat direktori ${REMOTE_PATH_QUOTED}...\";
mkdir -p ${REMOTE_PATH_QUOTED};

echo \"[REMOTE] Mengatur kepemilikan untuk pengguna ${REMOTE_USER_QUOTED}...\";
if command -v sudo &> /dev/null; then
    sudo chown -R ${REMOTE_USER_QUOTED}:${REMOTE_USER_QUOTED} ${REMOTE_PATH_QUOTED};
else
    chown -R ${REMOTE_USER_QUOTED}:${REMOTE_USER_QUOTED} ${REMOTE_PATH_QUOTED};
fi;

echo \"[REMOTE] Inisialisasi Git bare repository di ${REMOTE_PATH_QUOTED}...\";
if [ ! -d \"${REMOTE_PATH_QUOTED}/refs\" ]; then
    git init --bare ${REMOTE_PATH_QUOTED};
else
    echo \"[REMOTE] Git repository sudah ada.\";
fi;

echo \"[REMOTE] Persiapan selesai.\";
"

# Eksekusi blok perintah yang sudah dibangun menggunakan koneksi master
ssh -S "$CONTROL_PATH" "$MONITOR_USER@$WAZUH_MANAGER_IP" "$REMOTE_SCRIPT"

if [ $? -ne 0 ]; then
    warning_msg "Beberapa perintah persiapan di server remote mungkin gagal. Periksa output di atas."
else
    success_msg "Persiapan di server monitoring berhasil diselesaikan."
fi
# --- AKHIR PERUBAHAN DINAMIS ---


# Langkah 2: Salin kunci SSH menggunakan koneksi master yang sama
info_msg "Menyalin kunci SSH publik (tanpa meminta password lagi)..."
ssh-copy-id -o "ControlPath=$CONTROL_PATH" -i "$SSH_IDENTITY_FILE_PATH.pub" "$MONITOR_USER@$WAZUH_MANAGER_IP"
if [ $? -ne 0 ]; then
    ssh -S "$CONTROL_PATH" -O exit "$MONITOR_USER@$WAZUH_MANAGER_IP" 2>/dev/null || true
    error_exit "Gagal menyalin kunci SSH. Otomatisasi gagal."
fi
success_msg "Kunci SSH publik berhasil disalin secara otomatis."


# Langkah 3: Tutup koneksi master
info_msg "Menutup koneksi master SSH..."
ssh -S "$CONTROL_PATH" -O exit "$MONITOR_USER@$WAZUH_MANAGER_IP" 2>/dev/null || true
success_msg "Konfigurasi koneksi SSH telah selesai."
echo ""


# Mengatur remote Git sekarang setelah SSH key berhasil terpasang
cd "$WEB_DIR" || error_exit "Gagal masuk ke direktori $WEB_DIR"
REMOTE_GIT_URL="$MONITOR_USER@$WAZUH_MANAGER_IP:$REMOTE_GIT_BACKUP_PATH"

git remote remove monitoring 2>/dev/null || true
git remote add monitoring "$REMOTE_GIT_URL" || error_exit "Gagal mengatur remote Git."
success_msg "Remote Git 'monitoring' berhasil dikonfigurasi: $REMOTE_GIT_URL"

# 14. Menulis File Konfigurasi config.conf
# ----------------------------------------
info_msg "Menulis file konfigurasi lengkap: $SOC_CONFIG_DIR/config.conf..."

# Definisikan array DYNAMIC_DIRS
CONFIG_DYNAMIC_DIRS_ARRAY=("uploads" "cache" "tmp" "sessions")
CONFIG_DYNAMIC_DIRS_STRING="($(printf "\"%s\" " "${CONFIG_DYNAMIC_DIRS_ARRAY[@]}" | sed 's/ $//'))"

cat > "$SOC_CONFIG_DIR/config.conf" << EOF
# Konfigurasi Sistem SOC - NIST 800-61 Incident Response
# =======================================================

# Konfigurasi Umum
WEB_DIR="$WEB_DIR"
WEB_SERVER_USER="$WEB_SERVER_USER"
WEB_SERVER_GROUP="$WEB_SERVER_GROUP"
PASSWORD="$ENCODED_PASSWORD"

# Konfigurasi Server Monitoring/Wazuh Manager
MONITOR_IP="$WAZUH_MANAGER_IP"
MONITOR_USER="$MONITOR_USER"
WAZUH_MANAGER_IP="$WAZUH_MANAGER_IP"

# Konfigurasi Backup
REMOTE_GIT_BACKUP_PATH="$REMOTE_GIT_BACKUP_PATH"
SSH_IDENTITY_FILE="$SSH_IDENTITY_FILE_PATH"

# Konfigurasi Backup Dinamis
BACKUP_DYNAMIC="$BACKUP_DYNAMIC"
LOCAL_DYNAMIC_STAGING_DIR="$LOCAL_DYNAMIC_STAGING_DIR"
REMOTE_DYNAMIC_BACKUP_PATH="$REMOTE_DYNAMIC_BACKUP_PATH"
LOCAL_DYNAMIC_RESTORE_CACHE_DIR="$LOCAL_DYNAMIC_RESTORE_CACHE_DIR"
DYNAMIC_DIRS=$CONFIG_DYNAMIC_DIRS_STRING

# Konfigurasi Eradication
QUARANTINE_DIR="$QUARANTINE_DIR"
YARA_RULES_DIR="$YARA_RULES_DIR"
CLAMD_SOCKET="$CLAMD_SOCKET"
ERADICATION_SUSPICIOUS_PATTERNS="$DEFAULT_ERADICATION_PATTERNS"

# Konfigurasi Containment
DEFACE_RULE_IDS="$DEFACE_RULE_IDS"
ATTACK_RULE_IDS="$ATTACK_RULE_IDS"

# Konfigurasi Pengguna dan Grup
WAZUH_USER="$WAZUH_USER"
WAZUH_GROUP="$WAZUH_GROUP"
SHARED_AR_GROUP="$SHARED_AR_GROUP"

# Konfigurasi Integrasi MISP (CTI)
MISP_ENABLED="$MISP_ENABLED"
MISP_URL="$MISP_URL"
MISP_KEY="$MISP_KEY"
MISP_VERIFY_CERT="$MISP_VERIFY_CERT"
EOF

# Mengatur izin file konfigurasi
chown "root:$SHARED_AR_GROUP" "$SOC_CONFIG_DIR/config.conf"
chmod 640 "$SOC_CONFIG_DIR/config.conf"
success_msg "File konfigurasi $SOC_CONFIG_DIR/config.conf berhasil dibuat."

# 15. Menyalin dan Menyiapkan Script SOC
# ---------------------------------------
info_msg "Menyiapkan script-script SOC..."

# Membuat symbolic link untuk backward compatibility
if [ ! -f "/etc/web-backup/config.conf" ]; then
    mkdir -p "/etc/web-backup"
    ln -sf "$SOC_CONFIG_DIR/config.conf" "/etc/web-backup/config.conf"
    info_msg "Symbolic link backward compatibility dibuat: /etc/web-backup/config.conf"
fi
# Menyalin script containment.py ke Active Response directory
if [ -f "$SCRIPT_DIR/containment.py" ]; then
    cp "$SCRIPT_DIR/containment.py" "/var/ossec/active-response/bin/"
    chmod +x "/var/ossec/active-response/bin/containment.py"
    cp "$SCRIPT_DIR/containment.py" "/usr/local/bin/"
    chmod +x "/usr/local/bin/containment.py"
    success_msg "Script containment.py berhasil disalin."
else
    warning_msg "File containment.py tidak ditemukan di $SCRIPT_DIR. Melewati penyalinan."
fi

# Menyalin script eradication.py ke Active Response directory
if [ -f "$SCRIPT_DIR/eradication.py" ]; then
    cp "$SCRIPT_DIR/eradication.py" "/var/ossec/active-response/bin/"
    chmod +x "/var/ossec/active-response/bin/eradication.py"
    cp "$SCRIPT_DIR/eradication.py" "/usr/local/bin/"
    chmod +x "/usr/local/bin/eradication.py"
    success_msg "Script eradication.py berhasil disalin."
else
    warning_msg "File eradication.py tidak ditemukan di $SCRIPT_DIR. Melewati penyalinan."
fi

# Menyalin script restore_auto.py ke Active Response directory
if [ -f "$SCRIPT_DIR/restore_auto.py" ]; then
    cp "$SCRIPT_DIR/restore_auto.py" "/var/ossec/active-response/bin/"
    chmod +x "/var/ossec/active-response/bin/restore_auto.py"
    cp "$SCRIPT_DIR/restore_auto.py" "/usr/local/bin/"
    chmod +x "/usr/local/bin/restore_auto.py"
    success_msg "Script restore_auto.py berhasil disalin."
else
    warning_msg "File restore_auto.py tidak ditemukan di $SCRIPT_DIR. Melewati penyalinan."
fi

# Menyalin script backup.sh sebagai soc-backup
if [ -f "$SCRIPT_DIR/backup.sh" ]; then
    cp "$SCRIPT_DIR/backup.sh" "/usr/local/bin/soc-backup"
    chmod +x "/usr/local/bin/soc-backup"
    success_msg "Script backup.sh berhasil disalin sebagai soc-backup."
else
    warning_msg "File backup.sh tidak ditemukan di $SCRIPT_DIR. Melewati penyalinan."
fi

# Menyalin script restore.py sebagai web-restore
if [ -f "$SCRIPT_DIR/restore.py" ]; then
    cp "$SCRIPT_DIR/restore.py" "/usr/local/bin/web-restore"
    chmod +x "/usr/local/bin/web-restore"
    success_msg "Script restore.py berhasil disalin sebagai web-restore."
else
    warning_msg "File restore.py tidak ditemukan di $SCRIPT_DIR. Melewati penyalinan."
fi
# 16. Mengatur Izin dan Kepemilikan Script
# ----------------------------------------
info_msg "Mengatur izin dan kepemilikan script SOC..."

# Mengatur kepemilikan untuk Active Response scripts
chown "$WAZUH_USER:$WAZUH_GROUP" /var/ossec/active-response/bin/*.py 2>/dev/null || true

# Mengatur izin eksekusi untuk semua script SOC
chmod +x /usr/local/bin/soc-* 2>/dev/null || true
chmod +x /usr/local/bin/web-* 2>/dev/null || true

success_msg "Izin dan kepemilikan script berhasil diatur."

# 17. Start dan Enable Wazuh Agent
# --------------------------------
info_msg "Memulai dan mengaktifkan Wazuh Agent..."

systemctl enable wazuh-agent
systemctl restart wazuh-agent

# Tunggu beberapa detik untuk koneksi
sleep 5

if systemctl is-active --quiet wazuh-agent; then
    success_msg "Wazuh Agent berhasil diaktifkan dan berjalan."
    info_msg "Pastikan untuk mendaftarkan agent ini di Wazuh Manager dengan:"
    info_msg "/var/ossec/bin/agent-auth -m $WAZUH_MANAGER_IP"
else
    warning_msg "Wazuh Agent mungkin belum berjalan dengan baik. Periksa log: journalctl -u wazuh-agent"
fi

# 18. Tes Backup Awal
# -------------------
info_msg "Melakukan backup awal untuk pengujian..."

cd "$WEB_DIR" || error_exit "Gagal masuk ke direktori $WEB_DIR"

# Buat file test sederhana jika direktori kosong
if [ ! -f "index.html" ]; then
    cat > "index.html" << 'INDEX_EOF'
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SOC System - Security Operations Center</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            background: linear-gradient(135deg, #1e3c72 0%, #2a5298 100%);
            margin: 0;
            padding: 20px;
            color: white;
            min-height: 100vh;
        }
        .container {
            max-width: 800px;
            margin: 0 auto;
            text-align: center;
            padding: 40px;
        }
        h1 {
            font-size: 3em;
            margin-bottom: 20px;
            text-shadow: 2px 2px 4px rgba(0,0,0,0.3);
        }
        .status {
            background: rgba(0, 255, 0, 0.2);
            padding: 20px;
            border-radius: 10px;
            margin: 20px 0;
            border-left: 4px solid #00FF00;
        }
    </style>
</head>
<body>
    <div class="container">
        <h1>🛡️ SOC System Active</h1>
        <div class="status">
            <h2>Security Operations Center</h2>
            <p>Sistem monitoring keamanan berdasarkan NIST 800-61 Incident Response Life Cycle aktif.</p>
            <p>Web server dilindungi oleh Wazuh, YARA, dan ClamAV.</p>
        </div>
        <p>Sistem diinstal pada: $(date)</p>
    </div>
</body>
</html>
INDEX_EOF
    chown "$WEB_SERVER_USER:$WEB_SERVER_GROUP" "index.html"
fi

# Commit perubahan
git add .
git commit -m "SOC initial setup - $(date)" || true

info_msg "Backup awal selesai."
success_msg "Instalasi Sistem SOC telah selesai!"
echo "================================================================="
echo "            INSTALASI SELESAI & LANGKAH SELANJUTNYA              "
echo "================================================================="
echo "1. Pastikan SSH key public telah ditambahkan ke server monitoring."
echo "2. Daftarkan agent Wazuh di Manager: /var/ossec/bin/agent-auth -m $WAZUH_MANAGER_IP"
echo "3. Lakukan tes backup manual: sudo /usr/local/bin/soc-backup"
echo "4. Periksa log di /var/log/soc-backup.log dan /var/log/wazuh/active-response/"
echo "5. Log instalasi lengkap tersedia di: $LOG_FILE"
echo "================================================================="
