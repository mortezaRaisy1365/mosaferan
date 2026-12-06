# راه‌اندازی ذخیره‌سازی خصوصی Cloudflare R2 برای مسافران

این شاخه کد سایت را به یک Bucket خصوصی R2 با Binding زیر متصل می‌کند:

- نام Bucket: `mosaferan-private`
- نام Binding در Worker: `R2_BUCKET`

## ساخت Bucket

1. وارد داشبورد Cloudflare شوید.
2. از منوی **Storage & databases** وارد **R2** شوید.
3. روی **Create bucket** کلیک کنید.
4. نام Bucket را دقیقاً `mosaferan-private` قرار دهید.
5. دسترسی عمومی را فعال نکنید؛ Bucket باید خصوصی بماند.
6. منطقه را روی مقدار پیش‌فرض بگذارید و Bucket را بسازید.

## اتصال به Worker

فایل `wrangler.jsonc` در همین شاخه از قبل Binding با نام `R2_BUCKET` را به Bucket `mosaferan-private` تعریف کرده است. پس از ساخت Bucket، تغییرات این شاخه را به شاخه اصلی منتقل و Worker را Deploy کنید. اگر Cloudflare در پنل Binding را جداگانه مطالبه کرد، در **Workers & Pages → mosaferan → Settings → Bindings → Add → R2 bucket**، متغیر `R2_BUCKET` را به Bucket `mosaferan-private` وصل کنید.

## امنیت و سازگاری

- Bucket عمومی نمی‌شود و هیچ R2 API Key یا Secret لازم نیست.
- آپلود از مسیرهای هم‌مبدأ سایت و با نشست میزبان انجام می‌شود.
- Worker نوع فایل، امضای ابتدایی فایل و سقف حجم را کنترل می‌کند.
- KV فقط اطلاعات و مسیر فایل را نگه می‌دارد؛ محتوای فایل در R2 ذخیره می‌شود.
- مسیر عکس‌ها و مدارک قبلی در KV همچنان برای خواندن حفظ شده است؛ این تغییر فایل‌های قدیمی را حذف نمی‌کند.
- عکس‌های تازه در پنل مدیر از همان مسیر قبلی نمایش داده می‌شوند.
- برای مدارک دو مسیر خصوصی تعریف شده است:
  - میزبان: `/api/host/documents/property/file` و `/api/host/documents/tourism/file`
  - مدیر: `/api/admin/host-documents/property/file?phone=...` و `/api/admin/host-documents/tourism/file?phone=...`
