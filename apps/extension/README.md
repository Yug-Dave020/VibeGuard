# VibeGuard Side Panel Extension (MV3)

Minimal Chrome & Edge Manifest V3 Side Panel extension for running VibeGuard Live URL and GitHub Repository scans directly on your active tab. No build step required.

## Load Unpacked (Chrome / Edge)

1. Open `chrome://extensions` (or `edge://extensions`).
2. Enable **Developer mode** (top-right toggle).
3. Click **Load unpacked** and select the `apps/extension/` directory.
4. Pin **VibeGuard** to your toolbar and click the icon to open the Side Panel.

## Usage

- **Auto-detect**: Opens on a `https://github.com/{owner}/{repo}` tab in **GitHub Repo** mode, or any `http(s)://` site in **Live URL** mode. Use the refresh icon if you switch tabs.
- **API Environment**: Click the gear icon in the header to toggle between **Production** (`https://vibeguard-api-jbd8.onrender.com`) and **Local** (`http://localhost:8000`).
