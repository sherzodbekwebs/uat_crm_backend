#!/bin/bash
# UzAuto Trailer PBX installer for a fresh Ubuntu 24.04 VPS. Safe to run again after changing
# /etc/uat-pbx.env (it regenerates the configs and reloads).
#
#   sudo cp uat-pbx.env.example /etc/uat-pbx.env && sudo chmod 600 /etc/uat-pbx.env   # then fill it in
#   sudo bash install.sh
#
# Needs: DNS A record PBX_DOMAIN -> this server, ports 80/443 reachable for the certificate.
set -euo pipefail
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "Run as root (sudo)."; exit 1; }
[ -f /etc/uat-pbx.env ] || { echo "Create /etc/uat-pbx.env from uat-pbx.env.example first."; exit 1; }
chmod 600 /etc/uat-pbx.env
set -a; . /etc/uat-pbx.env; set +a

need() { [ -n "${!1:-}" ] || { echo "Missing $1 in /etc/uat-pbx.env"; exit 1; }; }
for v in PBX_DOMAIN CERT_EMAIL PBX_EVENT_SECRET PBX_SIP_SECRET CRM_EVENTS_URL EXTENSIONS FALLBACK_NUMBER RING_SECONDS WORK_HOURS; do need "$v"; done
[ ${#PBX_EVENT_SECRET} -ge 32 ] && [ ${#PBX_SIP_SECRET} -ge 32 ] || { echo "Secrets must be at least 32 characters."; exit 1; }

echo "== packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q asterisk asterisk-modules nginx certbot python3-certbot-nginx jq lame sox ufw fail2ban curl openssl gettext-base

PUBLIC_IP=$(curl -fsS -m 10 https://api.ipify.org || hostname -I | awk '{print $1}')
export PUBLIC_IP
echo "== public IP $PUBLIC_IP"

echo "== certificate"
mkdir -p /var/www/html
if [ ! -f "/etc/letsencrypt/live/$PBX_DOMAIN/fullchain.pem" ]; then
  systemctl stop nginx || true
  certbot certonly --standalone -n --agree-tos -m "$CERT_EMAIL" -d "$PBX_DOMAIN"
fi
install -d -o asterisk -g asterisk -m 750 /etc/asterisk/keys
copy_cert() {
  install -o asterisk -g asterisk -m 640 "/etc/letsencrypt/live/$PBX_DOMAIN/fullchain.pem" /etc/asterisk/keys/fullchain.pem
  install -o asterisk -g asterisk -m 640 "/etc/letsencrypt/live/$PBX_DOMAIN/privkey.pem" /etc/asterisk/keys/privkey.pem
}
copy_cert
# Renewals copy the certificate to Asterisk and reload it.
cat > /etc/letsencrypt/renewal-hooks/deploy/uat-pbx.sh <<HOOK
#!/bin/bash
install -o asterisk -g asterisk -m 640 /etc/letsencrypt/live/$PBX_DOMAIN/fullchain.pem /etc/asterisk/keys/fullchain.pem
install -o asterisk -g asterisk -m 640 /etc/letsencrypt/live/$PBX_DOMAIN/privkey.pem /etc/asterisk/keys/privkey.pem
asterisk -rx 'module reload res_http_websocket.so' >/dev/null 2>&1 || true
systemctl reload nginx || true
HOOK
chmod 755 /etc/letsencrypt/renewal-hooks/deploy/uat-pbx.sh

echo "== extensions and trunk"
sip_password() { printf '%s' "sip:$1" | openssl dgst -sha256 -hmac "$PBX_SIP_SECRET" | awk '{print $NF}' | cut -c1-24; }
GENERATED_ENDPOINTS=""
OPERATOR_DIAL=""
for ext in $EXTENSIONS; do
  [[ "$ext" =~ ^[0-9]{3,5}$ ]] || { echo "Bad extension $ext"; exit 1; }
  GENERATED_ENDPOINTS+="
[$ext](webrtc-endpoint)
auth=$ext
aors=$ext
callerid=\"Operator $ext\" <$ext>
[$ext](webrtc-auth)
username=$ext
password=$(sip_password "$ext")
[$ext](webrtc-aor)
"
  OPERATOR_DIAL+="${OPERATOR_DIAL:+&}PJSIP/$ext"
done

if [ -n "${UZT_HOST:-}" ]; then
  TRUNK_AUTH=""
  if [ "${UZT_AUTH_MODE:-register}" = register ]; then
    need UZT_USER; need UZT_PASSWORD
    TRUNK_AUTH="outbound_auth=uztelecom-auth
from_user=$UZT_USER"
  fi
  GENERATED_ENDPOINTS+="
[uztelecom]
type=endpoint
transport=transport-udp
context=from-trunk
disallow=all
allow=alaw,ulaw
aors=uztelecom
direct_media=no
rtp_symmetric=yes
force_rport=yes
rewrite_contact=yes
dtmf_mode=rfc4733
from_domain=$UZT_HOST
$TRUNK_AUTH
[uztelecom]
type=aor
contact=sip:$UZT_HOST:${UZT_PORT:-5060}
qualify_frequency=60
"
  if [ "${UZT_AUTH_MODE:-register}" = register ]; then
    GENERATED_ENDPOINTS+="[uztelecom-auth]
type=auth
auth_type=userpass
username=$UZT_USER
password=$UZT_PASSWORD
[uztelecom-reg]
type=registration
transport=transport-udp
outbound_auth=uztelecom-auth
server_uri=sip:$UZT_HOST:${UZT_PORT:-5060}
client_uri=sip:$UZT_USER@$UZT_HOST
contact_user=$UZT_USER
retry_interval=60
forbidden_retry_interval=600
expiration=300
line=yes
endpoint=uztelecom
"
  fi
  if [ -n "${UZT_IPS:-}" ]; then
    GENERATED_ENDPOINTS+="[uztelecom-identify]
type=identify
endpoint=uztelecom
match=$(echo "$UZT_IPS" | tr ' ' ',')
"
  fi
else
  echo "   (no Uztelecom trunk yet: only extension-to-extension calls will work)"
fi
export GENERATED_ENDPOINTS OPERATOR_DIAL
export UZT_NUMBER="${UZT_NUMBER:-}"

echo "== asterisk configs"
envsubst '${PUBLIC_IP} ${GENERATED_ENDPOINTS}' < asterisk/pjsip.conf.tmpl > /etc/asterisk/pjsip.conf
envsubst '${OPERATOR_DIAL} ${FALLBACK_NUMBER} ${RING_SECONDS} ${UZT_NUMBER} ${WORK_HOURS}' < asterisk/extensions.conf.tmpl > /etc/asterisk/extensions.conf
install -m 640 asterisk/http.conf /etc/asterisk/http.conf
install -m 640 asterisk/rtp.conf /etc/asterisk/rtp.conf
chown asterisk:asterisk /etc/asterisk/pjsip.conf /etc/asterisk/extensions.conf /etc/asterisk/http.conf /etc/asterisk/rtp.conf
chmod 640 /etc/asterisk/pjsip.conf
# No old chan_sip, no unused config files that could open other doors.
echo "noload => chan_sip.so" > /etc/asterisk/modules.conf.local 2>/dev/null || true
grep -q 'modules.conf.local' /etc/asterisk/modules.conf 2>/dev/null || echo '#include modules.conf.local' >> /etc/asterisk/modules.conf

echo "== scripts, recordings and the closed-hours message"
install -m 755 bin/uat-pbx-event /usr/local/bin/uat-pbx-event
install -m 755 bin/uat-pbx-mp3 /usr/local/bin/uat-pbx-mp3
install -d -o asterisk -g www-data -m 2750 /var/spool/asterisk/recordings
install -d -o asterisk -g asterisk -m 750 /var/lib/asterisk/sounds/custom
if [ -f sounds/uat-closed.mp3 ] || [ -f sounds/uat-closed.wav ]; then
  src=$(ls sounds/uat-closed.* | head -1)
  sox "$src" -r 8000 -c 1 -b 16 /var/lib/asterisk/sounds/custom/uat-closed.wav
  chown asterisk:asterisk /var/lib/asterisk/sounds/custom/uat-closed.wav
else
  echo "   (no sounds/uat-closed.mp3 yet: callers hear silence instead of the message)"
fi

echo "== nginx (recordings)"
envsubst '${PBX_DOMAIN} ${PBX_EVENT_SECRET}' < nginx-recordings.conf.tmpl > /etc/nginx/sites-available/uat-pbx
chmod 640 /etc/nginx/sites-available/uat-pbx
ln -sf /etc/nginx/sites-available/uat-pbx /etc/nginx/sites-enabled/uat-pbx
rm -f /etc/nginx/sites-enabled/default
nginx -t
systemctl enable --now nginx
systemctl reload nginx

echo "== firewall"
ufw default deny incoming >/dev/null
ufw default allow outgoing >/dev/null
ufw allow 22/tcp >/dev/null
ufw allow 80/tcp >/dev/null
ufw allow 443/tcp >/dev/null
ufw allow 8089/tcp >/dev/null
ufw allow 10000:20000/udp >/dev/null
if [ -n "${UZT_IPS:-}" ]; then
  for ip in $UZT_IPS; do ufw allow from "$ip" to any port 5060 proto udp >/dev/null; done
elif [ -n "${UZT_HOST:-}" ]; then
  for ip in $(getent ahostsv4 "$UZT_HOST" | awk '{print $1}' | sort -u); do ufw allow from "$ip" to any port 5060 proto udp >/dev/null; done
fi
ufw --force enable >/dev/null

echo "== fail2ban (blocks SIP password guessing)"
cat > /etc/fail2ban/jail.d/uat-pbx.conf <<'JAIL'
[asterisk]
enabled  = true
filter   = asterisk
logpath  = /var/log/asterisk/messages.log
maxretry = 5
findtime = 600
bantime  = 86400
JAIL
mkdir -p /var/log/asterisk
grep -q '^messages.log' /etc/asterisk/logger.conf 2>/dev/null || printf '\n[logfiles]\nmessages.log => notice,warning,error,security\n' >> /etc/asterisk/logger.conf
systemctl enable --now fail2ban
systemctl restart fail2ban

echo "== start"
systemctl enable asterisk
systemctl restart asterisk
sleep 3
asterisk -rx 'pjsip show endpoints' | tail -n +1 | head -40
asterisk -rx 'pjsip show registrations' || true

cat <<DONE

Done. Put these in the CRM (cPanel → Setup Node.js App → environment variables), then restart the app:
  PBX_EVENT_SECRET = (same as /etc/uat-pbx.env)
  PBX_SIP_SECRET   = (same as /etc/uat-pbx.env)
  PBX_WS_URL       = wss://$PBX_DOMAIN:8089/ws
  PBX_SIP_DOMAIN   = $PBX_DOMAIN
  PBX_RECORDINGS_URL = https://$PBX_DOMAIN/recordings
And in CRM → Foydalanuvchilar, give each operator an extension: $EXTENSIONS
DONE
