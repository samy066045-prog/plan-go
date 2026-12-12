# Plan – Cloudflare version (Worker + D1)

## Deploy (5 steps)
Requires Node 18+ and a free Cloudflare account.

    npm install
    npx wrangler login
    npx wrangler d1 create plan-app-db

Copy the `database_id` it prints into `wrangler.jsonc` (replace REPLACE_WITH_YOUR_DATABASE_ID), then:

    npm run db:init
    npm run deploy

Wrangler prints your live URL (https://plan-app.<your-subdomain>.workers.dev).

## Test locally first
    npm run db:init:local
    npm run dev
Open http://localhost:8787
