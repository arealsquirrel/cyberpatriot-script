#/bin/bash

replace_command() {
    local PATTERN="$1"
    local NEW_LINE="$2"
    local filename="$3"
  grep -q "$PATTERN" "$filename" && \
    sed -i "/$PATTERN/s/.*/$NEW_LINE/" "$filename" || \
    printf "\n$NEW_LINE" >> "$filename"
}

apt-get install apache2 -y
chown -R root:root /etc/apache2
chown -R root:root /etc/apache

replace_command "ServerTokens" "ServerTokens Prod" /etc/apache2/conf-available/security.conf
replace_command "ServerSignature" "ServerSignature Off" /etc/apache2/conf-available/security.conf
replace_command "TraceEnable" "TraceEnable Off" /etc/apache2/conf-available/security.conf
replace_command "Header always set X-Content-Type-Options" "Header always set X-Content-Type-Options \"nosniff\"" /etc/apache2/conf-available/security.conf
replace_command "Header always set X-FrameOptions" "Header always set X-Content-Type-Options \"SAMEORIGIN\"" /etc/apache2/conf-available/security.conf

# claude dont fail me now
TARGETS="$APACHE_DIR/apache2.conf $APACHE_DIR/sites-available/*.conf $APACHE_DIR/conf-available/*.conf"
for f in $TARGETS; do
  [ -f "$f" ] || continue
  # strip +Indexes / Indexes from Options lines (leaves -Indexes alone)
  sed -i -E '/^[[:space:]]*Options/ s/(^|[[:space:]])\+?Indexes/\1/g' "$f"
  sed -i -E '/^[[:space:]]*Options/ s/(^|[[:space:]])\+?Includes/\1/g' "$f"
  if [ "$FORCE_ALLOWOVERRIDE_NONE" = "yes" ]; then
    sed -i -E 's/^([[:space:]]*AllowOverride)[[:space:]]+All/\1 None/' "$f"
  fi
done

HARD="$APACHE_DIR/conf-available/zz-hardening.conf"
cat > "$HARD" <<'EOF'
# Added by secure_apache.sh
ServerTokens Prod
ServerSignature Off
TraceEnable Off
FileETag None

Timeout 60
KeepAlive On
MaxKeepAliveRequests 100
KeepAliveTimeout 5

LimitRequestLine 8190
LimitRequestFields 100
LimitRequestFieldSize 8190

<IfModule mod_reqtimeout.c>
    RequestReadTimeout header=20-40,MinRate=500 body=20,MinRate=500
</IfModule>

<IfModule mod_headers.c>
    Header always set X-Content-Type-Options "nosniff"
    Header always set X-Frame-Options "SAMEORIGIN"
    Header always set Referrer-Policy "strict-origin-when-cross-origin"
    Header unset X-Powered-By
</IfModule>

# Block access to hidden/sensitive files
<FilesMatch "^\.ht">
    Require all denied
</FilesMatch>
<DirectoryMatch "/\.(git|svn)">
    Require all denied
</DirectoryMatch>
<FilesMatch "\.(bak|old|orig|save|swp|sql|inc|log)$">
    Require all denied
</FilesMatch>

# Don't allow access to the whole filesystem
<Directory />
    Options None
    AllowOverride None
    Require all denied
</Directory>

# Strong TLS only (applies only if mod_ssl is enabled)
<IfModule mod_ssl.c>
    SSLProtocol all -SSLv2 -SSLv3 -TLSv1 -TLSv1.1
    SSLCipherSuite HIGH:!aNULL:!MD5:!3DES:!RC4:!eNULL
    SSLHonorCipherOrder on
    SSLCompression off
</IfModule>
EOF
a2enconf zz-hardening &>/dev/null

# ---------- 5. Make sure Apache doesn't run as root ----------
ENVV="$APACHE_DIR/envvars"
if [ -f "$ENVV" ]; then
  sed -i -E 's/^export APACHE_RUN_USER=.*/export APACHE_RUN_USER=www-data/' "$ENVV"
  sed -i -E 's/^export APACHE_RUN_GROUP=.*/export APACHE_RUN_GROUP=www-data/' "$ENVV"
fi

# ---------- 6. Permissions ----------
chown -R root:root "$APACHE_DIR"
chmod -R go-w "$APACHE_DIR"
chmod -R o-rwx "$APACHE_DIR"
[ -d /var/www ] && find /var/www -perm -o+w ! -type l -exec chmod o-w {} + 2>/dev/null
[ -d /var/log/apache2 ] && chmod 750 /var/log/apache2

a2enmod headers
a2enconf security
apache2ctl configtest 

systemctl restart apache2

echo "=== Unexpected files in web root ==="
find /var/www -type f \( -name "*.php" -o -name "*.sh" -o -name "*.pl" -o -name "*.py" -o -name "*.exe" \) 2>/dev/null | head -50

