# SecurityScanner — CyberIntel Toolkit

## 🚀 Deploy on Railway (Step by Step)

### Step 1 — GitHub
1. Go to github.com → sign in
2. Click **New repository**
3. Name: `SecurityScanner`
4. Set to **Private**
5. Click **Create repository**
6. Upload ALL files from this folder into it

### Step 2 — Railway Account
1. Go to **railway.app**
2. Click **Login** → **Login with GitHub**
3. Authorize Railway

### Step 3 — Create Project
1. Click **New Project**
2. Select **Deploy from GitHub repo**
3. Select your `SecurityScanner` repo
4. Railway auto-detects Python ✅

### Step 4 — Add PostgreSQL Database
1. Inside your project click **+ New**
2. Select **Database** → **PostgreSQL**
3. Railway creates it instantly ✅
4. Click on the Postgres service → **Variables** tab
5. Copy the **DATABASE_URL** value

### Step 5 — Set Environment Variables
Click your web service → **Variables** tab → add these:

| Key | Value |
|-----|-------|
| `ADMIN_KEY` | Your secret key (e.g. `MySecret_99!`) |
| `ADMIN_PASSWORD` | Your admin password (e.g. `Pass@2025`) |
| `DATABASE_URL` | Paste from Step 4 (Railway sets this automatically) |

### Step 6 — Deploy
Railway deploys automatically after setting variables.
Wait 2 minutes → your site is live!

Your URL will be: `https://securityscanner-production.up.railway.app`

---

## 🔐 Admin Login
- Email: `admin@secscanner.io`
- Password: whatever you set in `ADMIN_PASSWORD`

## 📊 Admin Panel
Log in as admin → click **Admin Panel** in sidebar
See all registered users, their emails, last login time

## 🏃 Run Locally
**Windows:** Double-click `start.bat`
**Mac/Linux:** `bash start.sh`
Then open: http://localhost:5000

Local admin login:
- Email: `admin@secscanner.io`
- Password: `Admin@1234`
