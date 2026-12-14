# UzAuto Trailer — o‘z IP-telefoniyamiz (Asterisk)

Uztelecom raqami → bizning VPS'dagi Asterisk ATS → CRM ichidagi brauzer telefoni.
Pullik xizmat (CallFlow, OnlinePBX) kerak emas.

## Qanday ishlaydi
- **Kiruvchi, ish vaqtida (Du–Sh 09:00–18:00):** ikkala operatorga birdan jiringlaydi (25 s) →
  javob bo‘lmasa **+998 94 650 01 00** ga o‘tadi (25 s) → u ham javob bermasa
  "Assalomu alaykum, UzAuto Trailer. Ish vaqtimiz 9:00 dan 18:00 gacha. Siz bilan albatta bog‘lanamiz" xabari.
- **Ish vaqtidan tashqari:** faqat shu xabar.
- **Chiquvchi:** CRM'dagi "Qo‘ng‘iroq" tugmasi yoki telefon paneli. Faqat O‘zbekiston raqamlari (firibgarlikdan himoya).
- Har bir qo‘ng‘iroq CRM'ga yoziladi (lead kartasidagi "Qo‘ng‘iroqlar"), gaplashilganlari yozib olinadi.
  Javobsiz va ish vaqtidan tashqari qo‘ng‘iroqlar leadga **qayta aloqa vazifasi** bo‘ladi
  (noma'lum raqam bo‘lsa — yangi lead).

## O‘rnatish (bir marta)
1. **VPS**: Ubuntu 24.04, 2 vCPU, 4 GB RAM, 80 GB disk, statik IP.
2. **DNS** (cPanel → Zone Editor): `pbx.uzautotrailer.uz` A yozuvi → VPS IP.
3. **Uztelecom**dan SIP trunk ma'lumotlari (host, login, parol yoki IP bo‘yicha ulanish, raqam ko‘rinishi).
4. Serverda:
   ```bash
   git clone https://github.com/sherzodbekwebs/uat_crm_backend.git && cd uat_crm_backend/pbx
   sudo cp uat-pbx.env.example /etc/uat-pbx.env && sudo chmod 600 /etc/uat-pbx.env
   sudo nano /etc/uat-pbx.env        # to‘ldiring (sirlar: openssl rand -hex 32)
   # ovozli xabar: sounds/uat-closed.mp3 (telefonda yozib oling)
   sudo bash install.sh
   ```
5. **CRM** (cPanel → Setup Node.js App → Environment variables), so‘ng Restart:
   `PBX_EVENT_SECRET`, `PBX_SIP_SECRET` (serverdagi bilan bir xil), `PBX_WS_URL=wss://pbx.uzautotrailer.uz:8089/ws`,
   `PBX_SIP_DOMAIN=pbx.uzautotrailer.uz`, `PBX_RECORDINGS_URL=https://pbx.uzautotrailer.uz/recordings`.
6. **CRM → Foydalanuvchilar**: operatorlarga ichki raqam (1001, 1002) bering. Ular CRM'ga kirganda telefon o‘zi ulanadi.

Sozlamani o‘zgartirish (ish vaqti, yo‘naltirish raqami, operatorlar): `/etc/uat-pbx.env` → `sudo bash install.sh`.

## Xavfsizlik
- Firewall: faqat 22, 80/443, 8089 (WebSocket), 10000–20000/udp (ovoz); 5060 faqat Uztelecom IP'lari uchun.
- fail2ban: SIP parolini tanlashga urinish → 24 soat blok.
- Chiquvchi qo‘ng‘iroqlar faqat +998; parollar `PBX_SIP_SECRET`dan hosil qilinadi, hech qayerda ochiq saqlanmaydi.
- Yozuvlar faqat CRM bergan 5 daqiqalik imzoli havola bilan ochiladi.

## Yozuvlar va disk
~0.5 MB/daqiqa. Kuniga 50 qo‘ng‘iroq × 3 daq ≈ 27 GB/yil. Yozuvlar o‘chirilmaydi
(`/var/spool/asterisk/recordings`). Disk 80% to‘lsa, eski yillarni arxivga ko‘chirish kerak.

## Tekshirish
```bash
sudo asterisk -rx 'pjsip show registrations'   # Uztelecom: Registered
sudo asterisk -rx 'pjsip show contacts'        # 1001/1002: operatorlar onlayn
tail -f /var/log/asterisk/crm-failed.log       # CRM'ga yetmagan hodisalar (bo‘sh bo‘lishi kerak)
```
