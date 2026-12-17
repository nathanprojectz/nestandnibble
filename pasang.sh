#!/bin/sh
# Jalankan dari dalam folder ini:  sh pasang.sh
set -e
echo "1/3 Membuat tabel di database ONLINE..."
npx wrangler d1 execute nest-nibble-db --remote --file=schema.sql
echo "2/3 Pasang kunci email (tempel API Key dari resend.com lalu Enter)..."
npx wrangler secret put RESEND_API_KEY
echo "3/3 Deploy..."
npx wrangler deploy
echo "SELESAI. Buka alamat https://nest-nibble.<akun>.workers.dev"
