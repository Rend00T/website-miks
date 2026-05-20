# SOC Target Website

A lightweight TypeScript Express web application that acts as a target for SOC testing and Wazuh alert generation.

## Features

- Web pages for `Home`, `Login`, `Search`, `Upload`, and `Admin`
- Suspicious activity detection on login and search input
- Request logging to `logs/access.log`
- Security event logging to `logs/security.log`
- Simple in-memory authentication simulation
- File upload endpoint for attack simulation

## Install

1. Open the project folder.
2. Run `npm install`.
3. Run `npm run dev` for development or `npm run build && npm start` for production.

## Usage

- `http://localhost:3000` — Home page
- `http://localhost:3000/login` — Login page
- `http://localhost:3000/register` — Register page
- `http://localhost:3000/home` — Dashboard page after login
- `http://localhost:3000/search?q=<query>` — Search page
- `http://localhost:3000/upload` — File upload page
- `http://localhost:3000/admin` — Admin page (requires login)

## Notes for SOC testing

- Configure your Wazuh Agent to monitor `logs/access.log` and `logs/security.log`.
- Use the login form, search endpoint, and upload endpoint to generate web events.
- The app will log suspicious input patterns like SQL keywords and brute-force attempts.
