# M/S Nazmul Twisting Mills — Labour Billing PWA

An offline-first, mobile-responsive Progressive Web App (PWA) for **M/S Nazmul Twisting Mills** (Telkupi, Ward No. 7, Sirajganj Sadar, Sirajganj-6700, Bangladesh).

## Files Included
- `index.html` — App shell (Dashboard, Weekly Bill, Customer Ledger, Expenses & P&L, History & Search, Settings & Backup)
- `styles.css` — Responsive mobile-first styling and `@media print` PDF layout
- `app.js` — Offline-first `localStorage` logic, grouped worker payroll calculations, delivery driver manual Taka entry, CSV/TXT export, optional SHA-256 app lock, and AES-GCM encrypted JSON backups
- `manifest.json` — Standalone Android/desktop PWA manifest
- `sw.js` — Offline-first service worker cache (`ntm-billing-pwa-v3`)
- `icon-192.png` — 192×192 home screen icon
- `icon-512.png` — 512×512 app icon
- `icon-maskable-512.png` — 512×512 maskable Android icon

## Defaults Pre-Loaded (All Editable in Settings)
- **Main Machine Rate:** 45.00 Tk (default workers: Saddam, Nazmul)
- **Drum Machine Rate:** 28.00 Tk (default workers: Ayesha, Rasheda)
- **Kun Machine Rate:** 19.00 Tk (default worker: Karim)
- **Customer Processing Rate:** 23.00 Tk/lb
- **Rate Basis:** Defaults to **Per 1 lb** (`Prod × Rate`, matching `Bill_Calculator.py`), with a toggle for **Per 10 lb unit** (`(Prod / 10) × Rate`).
- **Delivery Drivers:** Add any driver and enter agreed weekly/trip pay manually in Taka (৳).

## Quick Deployment (GitHub Pages / Netlify / APK)
1. Extract this ZIP archive into a folder or push all files to a GitHub repository root (e.g., `ntm-billing`).
2. Enable **GitHub Pages** (Settings → Pages → Deploy from branch `main` `/root`) or drag-and-drop the extracted folder into **Netlify Drop**.
3. Open the HTTPS URL in Chrome on Android and choose **Install app** / **Add to Home screen**.
4. To package a standalone Android `.apk`, paste the live HTTPS URL into **PWABuilder** (`pwabuilder.com`).

## Notes on Offline PDF & Backups
- Clicking **Print / PDF** opens your device's print dialog (choose **Save as PDF**) with clean mill headers and totals — works 100% offline with zero external libraries.
- Use **Settings → Backup & Restore** to download a plain or **password-encrypted (AES-GCM)** `.json` backup and upload it to Google Drive for safekeeping.
