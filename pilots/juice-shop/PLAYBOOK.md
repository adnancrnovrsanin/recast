# OWASP Juice Shop legacy-port migration playbook

This playbook runs a `legacy-port` migration of pinned OWASP Juice Shop `v17.1.1` under the `web` `Profile` and `trusted` execution policy. Keep the cloned Target and migration workspace outside the `recast` git repository.

## 1. Fetch pinned Juice Shop outside the repository

Clone tag `v17.1.1` into an external directory and verify the checked-out tag and `package.json` version.

```powershell
python pilots/juice-shop/fetch_target.py --dest C:\work\targets\juice-shop-v17.1.1
```

Passing any destination inside the `recast` repository exits with code `2`.

## 2. Verify toolchain and start the Target

Check web tooling first, then install and start the external Target locally on port `3000`.

```powershell
recast doctor --profile web --json
recast setup --profile web
cd C:\work\targets\juice-shop-v17.1.1
npm install
npm start
```

## 3. Initialize the migration workspace and run Recon

Create an external workspace directory and initialize Recast with `legacy-port`. Without `--input`, `recast recon` creates only a single placeholder `s1` `Slice`, so write `recon-draft.json` first to seed `crown_jewels` and the `Slice Queue` from `pilots/juice-shop/acceptance_checklist.json`.

```json
{
  "schema_version": 1,
  "crown_jewels": [
    {
      "id": "cj-pricing",
      "name": "Basket, coupon, and pricing calculation",
      "location": "basket-pricing",
      "risk": "Discount stacking, rounding, and SQLite line-item state must match Juice Shop v17.1.1"
    }
  ],
  "slices": [
    { "id": "catalog-search", "title": "Product catalog and search", "group": "storefront", "order": 1, "depends_on": [] },
    { "id": "auth-profile", "title": "Authentication and user profile", "group": "identity", "order": 2, "depends_on": [] },
    { "id": "basket-pricing", "title": "Basket, coupon, and pricing Crown Jewel", "group": "crown-jewel", "order": 3, "depends_on": ["catalog-search", "auth-profile"] },
    { "id": "reviews", "title": "Product reviews", "group": "storefront", "order": 4, "depends_on": ["catalog-search", "auth-profile"] },
    { "id": "addresses", "title": "Delivery addresses", "group": "checkout", "order": 5, "depends_on": ["auth-profile"] },
    { "id": "checkout", "title": "Checkout and payment flow", "group": "checkout", "order": 6, "depends_on": ["basket-pricing", "addresses"] },
    { "id": "order-history", "title": "Order history and tracking", "group": "checkout", "order": 7, "depends_on": ["checkout"] },
    { "id": "admin-views", "title": "Admin management views", "group": "admin", "order": 8, "depends_on": ["auth-profile", "catalog-search"] }
  ]
}
```

Then run `Recon` with `--input`, review `.recast/recon.md`, and clear the opening `Milestone` pause.

```powershell
mkdir C:\work\migrations\juice-shop-recast
cd C:\work\migrations\juice-shop-recast
recast init `
  --target http://127.0.0.1:3000 `
  --kind url `
  --mode migration `
  --isolation legacy-port `
  --trust trusted `
  --profile web `
  --subprofile web
recast recon --input .\recon-draft.json
recast pause status --json
recast pause resume
```

Capture live DOM state, console output, and HTTP HAR traffic during Study with the web bridges:

```powershell
recast tool web web_cdp --params '{"url":"http://127.0.0.1:3000/#/search"}'
recast tool web web_proxy --params '{"action":"record","listen_port":8080,"timeout_secs":30}'
```

## 4. Execute required Slices and Decision rules

Process the `Slice Queue` in order:

1. `catalog-search`: product listing, pagination, and search queries.
2. `auth-profile`: registration, login, JWT session, password change, and user profile.
3. `basket-pricing`: basket item mutations, coupon discounts, pricing totals, and SQLite state parity.
4. `reviews`: product review listing and submission.
5. `addresses`: delivery address creation, edit, and deletion.
6. `checkout`: delivery options, payment methods, and order submission.
7. `order-history`: order confirmation, customer history, and tracking view.
8. `admin-views`: administration product, feedback, and user overview pages.

Apply explicit `Decision` classifications across every `Slice`:

- `parity`: preserve exact behavior for storefront navigation, `basket-pricing` `Crown Jewel` math, checkout, order history, and SQLite table state.
- `improve`: replace intentional security flaws such as SQL injection in search and login, weak token handling, and unsanitized review inputs with parameterized queries and input validation.
- `drop`: exclude the CTF scoreboard, hacking-instructor overlays, and challenge completion triggers.

Example Decide commands for `catalog-search` and `basket-pricing`:

```powershell
recast slice start catalog-search
recast evidence add --id ev-catalog-har --kind har --file .\catalog_search.har --summary "Catalog and search API responses"
recast claim add --id c-catalog-shape --slice catalog-search --statement "GET /rest/products/search returns status success and array data of product objects" --status unknown
recast claim prove c-catalog-shape --evidence ev-catalog-har
recast slice decide catalog-search --behavior "Product search JSON response schema" --kind parity --claim c-catalog-shape
recast slice decide catalog-search --behavior "SQL query parameterization in search" --kind improve --notes "Replace raw concatenated query with parameterized filter"
recast slice decide catalog-search --behavior "CTF challenge unlock triggers on search" --kind drop --notes "Exclude hacking-challenge hooks"
```

### SQLite state diffing for the pricing Crown Jewel

Compare the baseline SQLite database snapshot from the Target against your candidate database after replaying identical basket and coupon actions.

```powershell
recast diff sqlite C:\work\migrations\juice-shop-recast\baseline.sqlite C:\work\migrations\juice-shop-recast\candidate.sqlite --json
```

Include `recast diff sqlite` in the `basket-pricing` `Slice` `Parity Check` so mismatches exit `1` and pass exits `0`.

## 5. Fault injection: check-failure Escalation

Verify that four consecutive `Parity Check` failures raise an `Escalation` pause.

1. On an active `Slice` in `build` or `check`, point a `Parity Check` command at an intentionally wrong coupon calculation so it exits `1`.
2. Run `recast slice check <id>` four times in sequence.

```powershell
recast slice check basket-pricing --json
recast slice check basket-pricing --json
recast slice check basket-pricing --json
recast slice check basket-pricing --json
```

3. After the fourth mismatch, confirm Recast sets the `check_failures_exceeded` `Escalation` pause and blocks further checks until reviewed.

```powershell
recast pause status --json
```

4. Fix the candidate coupon rounding defect, resume the pause, and re-run verification.

```powershell
recast pause resume
recast slice check basket-pricing
recast slice verify basket-pricing
```
