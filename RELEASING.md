# Releasing

A release is one commit and one tag. The workflow `Publish package` does the rest.

1. Set the new version in four places: `package.json`, `server.json` (two fields) and the `McpServer` line in `src/index.js`.
2. Commit, then push the commit and a tag with the same number:

   ```bash
   git tag v1.0.4
   git push origin main v1.0.4
   ```

3. The workflow checks that the four versions and the tag agree, runs the start-up test (`node test/smoke.mjs`), publishes the package to npm and publishes the entry to the MCP registry. `npm publish` first runs `npm test` (the package's `prepublishOnly` script): the start-up test and the link test (`node test/links.mjs`). A test that fails stops the publication.

Notes:

- npm receives the package through trusted publishing from this workflow; no npm token is stored.
- The registry confirms the domain through the key in the repository secret `MCP_PRIVATE_KEY`; its public half is served at `https://offensive360.com/.well-known/mcp-registry-auth`.
- Starting the workflow by hand runs every check, both tests and the registry sign-in without publishing.
- Before a release, run `npm test` in a clone after `npm install --omit=dev`. The link test builds a temporary folder with symbolic links and checks the archive the server would upload; it talks to 127.0.0.1 only.
- npm can take several minutes to serve a new version. The registry step waits up to nine minutes for it, because the registry checks npm before it accepts the entry.
- Both publish steps skip a version that is already published, so a failed run can be started again.
- A published version cannot be changed. A correction is a new version.
