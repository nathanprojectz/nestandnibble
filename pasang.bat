@echo off
echo 1/3 Membuat tabel di database ONLINE...
call npx wrangler d1 execute nest-nibble-db --remote --file=schema.sql || goto err
echo 2/3 Pasang kunci email (tempel API Key dari resend.com lalu Enter)...
call npx wrangler secret put RESEND_API_KEY || goto err
echo 3/3 Deploy...
call npx wrangler deploy || goto err
echo SELESAI. Buka alamat https://nest-nibble.AKUN.workers.dev
goto end
:err
echo GAGAL. Kirim pesan error di atas ke Claude.
:end
pause
