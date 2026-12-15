# Task for the next agent (DeepSeek): finish the 1.4.2 release

Written 2026-12-15 for the owner. Work in this repo (`Red-Center-Studio/agent-tollbooth-402`) on `main`.

## Where it stands

- Pull request #3 is merged: `facilitator_unreachable` now tells buyers to resend the same `PAYMENT-SIGNATURE`.
- `main` has `packages/edge-middleware/package.json` at `1.4.2` (commit `495546b`). All 69 tests pass.
- The `v1.4.2` tag has NOT been pushed, so nothing is published. npm still shows `1.4.1` as the latest.
- A `v*` tag starts two workflows: `.github/workflows/publish-npm.yml` (stages the npm package) and
  `.github/workflows/publish-mcp.yml` (publishes `server.json` to the Official MCP Registry).

## Steps

1. `git pull` on `main`.
2. Update `server.json` `"version"` from `1.3.0` to `1.4.2`. The registry refuses a version it already has, so the
   registry workflow fails if you skip this. Change nothing else in the file.
3. Run `npm ci`, `npm run validate`, `npm test` and `npm run build`. All must pass.
4. Commit: `Release 1.4.2: MCP Registry version`. Push to `main`.
5. Tag and push the tag:
   ```
   git tag -a v1.4.2 -m "v1.4.2: clearer facilitator_unreachable advice"
   git push origin v1.4.2
   ```
6. Check both workflow runs on the Actions tab finish green:
   - "Publish edge middleware to npm" must end with the package staged (not "already on npm").
   - "Publish to Official MCP Registry" must publish `1.4.2`.
   If one fails, read its log, fix the cause and report it. Do not delete or move the tag, and do not
   publish by hand from your machine.
7. Tell the owner the results.

## Owner's step, not yours

The npm workflow only stages the version (`npm stage publish`). It goes live after the owner approves it on
npmjs.com with their own 2FA. You cannot do this and must not try: no npm tokens, no sign-in, no `npm stage approve`.
Once the stage run is green, tell the owner: "1.4.2 is staged, approve it on npmjs.com to make it live."

## Do not

- Change any code, tests or other version numbers.
- Publish or deploy anything else (the clearinghouse Worker is not part of this release).
- Leave this file behind: delete it in the step 4 commit.
