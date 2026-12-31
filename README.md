# CircleSignal

CircleSignal is a client-only verification app with rotating codes, one-way proofs, and hybrid post-quantum channel setup. Serve it over HTTPS or use HTTP on `localhost` for development. Once the page has loaded, channel setup, code verification, and the local vault run offline. Google Drive backup and restore require a connection.

## Run locally

From this directory:

```bash
npm start
```

Then open [http://localhost:4173](http://localhost:4173).

All application code still runs in the browser. The local server only delivers the static HTML, CSS, and JavaScript files. Use the same URL and port each time because browser storage is scoped to its origin.

## Standalone password generator

Open [password.html](http://localhost:4173/password.html) directly, or append `password.html` to the deployed site’s base URL. The generator has no link on the CircleSignal home page. It runs locally after loading and never reads the vault, saves passwords or sends them to a server. **Copy password** puts the current password on the system clipboard.

- **Random** generates 1–128 characters. Set exact counts for digits and symbols. Uppercase and lowercase letters fill the other positions. The default is 24 characters with four digits and four symbols.
- **Memorable** draws 1–24 words independently from the 18,325-word AgileWords list. The default is eight lowercase words with a fresh random symbol between each pair. **Mixed case** gives each whole word an independent 50% chance of being uppercase. A fixed separator is also available.
- **Allowed symbols** lets you choose separate sets for Random passwords and Memorable separators. Clear the selection and choose individual symbols for sites with specific restrictions. A symbol may appear more than once.

The generator remembers the last mode and each mode’s last valid settings in this browser’s local storage. Reopening the page generates a fresh password. If storage is blocked, the settings last only until you close or reload the page.

On iPhone, iPad and Mac, turn on **Launch Apple Passwords** below **Allowed symbols** to see the setup instructions. In Shortcuts, create **Open Passwords** with one **Open App** action that opens **Passwords**. Select **Done** in the generator to show **Add to Apple Passwords** and remember your choice in this browser. Escape cancels setup. Turning the switch off hides the button and clears this preference without deleting the shortcut.

**Add to Apple Passwords** copies the current password and runs the shortcut. The shortcut URL contains only the shortcut name. If Passwords doesn’t open, select the same button again. You paste and save the password in the Passwords app.

The generator uses Web Crypto randomness with rejection sampling. It shuffles random character passwords uniformly. The entropy estimate rounds down the base-2 logarithm of the number of possible outputs for the chosen settings. This includes the possible placements of each character type or the independent separator choices between words. Mixed case adds one bit per word. Fixed separators and lowercase add no randomness.

Select **ⓘ** beside the entropy estimate to see the CircleSignal strength rating and exact number of possible passwords. The panel uses the same illustrative rate of 20 billion guesses per second as the code strength display. It uses the full count to estimate the average time to guess and the time to try all possibilities. Actual offline guessing speeds vary with hardware and password storage.

## Simple mode

Once a channel is available, **Simple mode** replaces the normal workspace with one large active code or proof phrase, the person's name and photo, and a visual list of the other available channels. The mode preference is stored in local browser storage for that origin. Pressing the camera icon opens the operating system's image picker; saved-channel photos are resized locally and stored inside the encrypted vault entry.

## Build versions and deployment

`npm start` generates `version.json` for the main app and `version-data.js` for the generator from the same commit. The generator loads the metadata as a local module so it can keep blocking network API calls. Both footers link `YYYY.MM.<7-character Git commit>` to that exact commit, with `.d` appended when tracked files differ from `HEAD`. A missing version leaves the generator usable. Both files are generated locally and ignored by Git.

`npm run build:pages` prepares the static site in `dist/`. GitHub Pages publishes this directory. The build adds the commit SHA to the URLs of local stylesheets, scripts and their imports so new HTML loads fresh dependencies after a release. CI can supply `GITHUB_SHA` or `COMMIT_SHA`.

## Important security and liability limitations

CircleSignal compares possession of configured cryptographic material. It does not establish a person's identity, authority, honesty, intent, or physical presence, and it cannot guarantee that a person, conversation, device, channel, or request is legitimate, private, uncompromised, or secure. Codes and proofs can be shared, relayed, coerced, stolen, guessed, or generated on a compromised device.

**Client-only proof-state limitation:** CircleSignal has no server, shared ledger, or authoritative record of which one-way proofs have already been accepted. Replay resistance depends on each verifier retaining its newest local hash-chain anchor. A phrase rejected by the current verifier can be accepted again by a stale, duplicated, restored, cleared, or rolled-back verifier state. Multiple verifier devices and backups can also diverge. Treat “consumed” as a change to one local verifier state—not a guarantee that a proof is globally or permanently unreplayable—and independently confirm sensitive requests through a previously trusted channel.

To the fullest extent permitted by law, this app is provided “as is” and “as available,” without warranties or guarantees, and the developer is not liable for loss or harm arising from its use, misuse or reliance on its results. It is important to independently confirm the person and every sensitive, unusual, urgent, or high-value request using a previously trusted contact method before sharing information, sending money, granting access, or acting. You assume all risk of use.

This notice describes intended product limitations; it is not legal advice and does not replace advice from a qualified lawyer about enforceability, consumer-protection rules, privacy obligations, or the terms needed for a particular deployment or jurisdiction.

## Pay what you want

CircleSignal is available without payment. Anyone who wants to support continued development can make an optional [pay-what-you-want contribution](https://paypal.me/noddson).

## Channel setup exchange

1. The recipient opens **Join a channel** and creates a `CSR3-` pairing request. They copy it to the creator and keep the same tab open so it retains the temporary private key.
2. The creator pastes the request and compares its fingerprint with the recipient through a separate, trusted contact method. Confirm the match before creating the encrypted `CS3-` reply.
3. The recipient pastes or scans the reply and compares its setup fingerprint with the creator through a trusted contact method before accepting the channel.

- `CS3-` uses [HPKE](https://www.rfc-editor.org/rfc/rfc9180.html) with the [X-Wing draft KEM](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/), which combines ML-KEM-768 and X25519, plus HKDF-SHA-256 and AES-256-GCM. The HPKE context binds the recipient request. The fingerprints use domain-separated 96-bit truncated SHA-256 hashes of the request and of the request and reply together. Both comparisons are required for the parties to authenticate the exchange.
- The recipient private key lives only in the setup tab and is released on import, cancellation, vault locking, navigation, or request replacement. If the tab reloads or the key is gone, create a new request. The vault saves the accepted channel when requested.
- Existing `CS2-` packages can still be opened with their original eight-word passphrase and fingerprint check. Existing saved channels retain their original protocol. To move an older channel to the new exchange, create a fresh pair on both devices.
- **Show QR** renders only the encrypted setup package locally. The QR is hidden until requested and cleared from its canvas when hidden or when setup finishes.
- On import, **Enable camera scanner** requests camera permission only after the button is pressed. It prefers the browser's native QR detector and falls back to the locally vendored `jsQR` decoder.
- Camera frames are processed only in page memory, are never uploaded or saved, and capture stops after a successful scan, cancellation, tab change, page hiding, or navigation.
- Camera access requires HTTPS or `localhost`. Pasting the setup code remains available if permission is denied or no camera is present.
The cryptography bundle, QR encoder, and fallback decoder are vendored for offline use. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Encrypted local vault

Vault v3 encrypts saved channels and contact photos in IndexedDB with AES-256-GCM and a random 256-bit data key. The default recovery method generates a 256-bit `CSVR-…` code, then uses HKDF-SHA-256 and a random 128-bit salt to derive its wrapping key. Save or download the code before creating the vault or changing recovery. The downloaded text file contains the plaintext code. Protect it as you would a password.

You can choose a recovery password of 8–128 characters. CircleSignal checks it locally for common and predictable values and uses Argon2id with 64 MiB, three passes, one lane, and a fresh 128-bit salt. Prefer a long, unique password if you choose this option. Compatible browsers can also enable passkey unlock. WebAuthn PRF provides a 32-byte secret that HKDF uses to derive a device wrapping key. CircleSignal persists the encrypted data key and the public credential metadata needed for unlock. The browser and passkey provider perform system user verification.

Existing vaults and Drive backups using v1 or v2 use PBKDF2-HMAC-SHA-256 for recovery. A successful recovery password or code unlock upgrades the vault to v3 and switches the existing recovery secret to Argon2id. The migration preserves entries, counters, proof state, photos, and audit history. For a v2 vault with device unlock, it keeps the existing data key so the passkey wrapper still works. Explicitly changing recovery through vault options rotates the data key and allows you to configure device unlock. If you use Drive backups, create a fresh backup after the upgrade. Previously copied backups retain their original protection.

If the browser cannot complete the upgrade during unlock, it opens the verified legacy vault. You can switch to a generated recovery code under **Vault options** → **Change vault recovery**.

The same gear controls automatic secure locking. It defaults to 10 minutes of inactivity, with choices of 3, 5, 10, 15, 20, 30, 45, or 60 minutes, plus Never. Selecting Never requires a separate warning and confirmation because it is inadvisable on a device another person may access. Foreground and background time use the same inactivity clock; backgrounding does not introduce a separate deadline or reset the selected interval. Manual, inactivity, and page-exit locking all use one routine that stops the camera, clears sensitive inputs and rendered output (including codes, phrases, fingerprints, photos, and lists), removes dynamic event-bearing children, clears proof/context caches and pending operations, disconnects the in-memory Google Drive token, discards decrypted entries, and drops the vault-key reference. Passkey unlock makes returning to the encrypted vault practical. JavaScript cannot guarantee immediate physical-memory zeroization because garbage collection is controlled by the runtime.

The encrypted vault payload also contains a capped internal audit log of up to 100 security-relevant choices and lifecycle events. Each item contains only an ISO timestamp in `date` and an allowlisted `action`; it never contains a password, recovery code, channel name, generated CircleSignal, contact, Google account or file identifier, or free-form detail. Current actions record acceptance of a Weak or Good recovery password, creation of a below-Good CircleSignal format, confirmation that automatic locking was disabled, vault recovery changes, device-unlock enablement or removal, recovery-code downloads, completed Google Drive backups or restores, and the fifth consecutive failed recovery-secret unlock. Ordinary unlocks, passkey cancellations, connection attempts, and failed or cancelled backup operations are not recorded. The representation inside the authenticated ciphertext is `"auditLog": [{ "date": "2026-08-21T15:04:05.000Z", "action": "automatic_lock_disabled" }]`. Existing vault payloads that contain only the legacy entry array open with an empty audit log and migrate on their next save. This is a local history aid, not an append-only or tamper-proof compliance log: anyone who can run the unlocked application can alter its in-memory state, and restoring an older encrypted backup also restores its older audit history.

For diagnostics, loading CircleSignal with the exact URL parameter `viewauditlog=true` adds a **View Audit Log** control to the vault gear menu. The control is available only while the vault is unlocked, displays the decrypted date and friendly action name newest-first, and provides no copy or export function. Without that parameter, the audit log has no visible user-interface entry point.

If a loggable choice or event occurs while the vault is locked or before it exists, the date/action pair waits in a small LocalStorage queue and is moved into authenticated vault ciphertext on the next successful creation or unlock save. The queue uses the same strict two-field schema and is removed after the encrypted save; because it is temporarily outside the vault, local software with browser-profile access could read or change it. A separate capped LocalStorage counter tracks consecutive recovery-secret unlock failures, creates one pending audit event when the fifth failure occurs, and resets after any successful recovery-secret or device unlock. Purging the vault also removes the pending queue and failure counter.

The same gear offers **Purge vault**, protected by two warning and confirmation stages. Purging permanently deletes the encrypted vault record in the current browser context, including all saved channels, photos, counters, and proof state. The final confirmation can also revoke CircleSignal's Google Drive permission and, optionally, delete the Google Drive backup before revocation. Unsaved in-memory channels are not deleted. A CircleSignal passkey may remain listed in the operating system's credential manager because websites cannot delete it directly, but it is useless after its corresponding encrypted vault record is purged.

Without an unlocked vault and an explicitly selected save option, channels, cryptographic material, counters, proof state, and contact photos remain only in the current page's memory and disappear on reload or close. They are not written to plaintext browser storage. The non-sensitive simple-mode and automatic-lock preferences are stored in LocalStorage, along with the strictly limited pending audit date/action queue described above when the vault is unavailable for encryption.

This protects secrets **at rest** while the vault is locked or the browser is closed. It does not protect an unlocked session: the page's JavaScript must be able to use the key and decrypted channel material, so a compromised page, browser extension, browser profile, or device could expose it. JavaScript also cannot guarantee immediate zeroization after locking because garbage collection is controlled by the runtime.

WebAuthn PRF binds the device-unlock wrapping secret to a passkey and requires the browser's system user-verification ceremony. It does not turn the static site into a native keychain: after a successful unlock, the page's JavaScript runtime still receives a usable in-memory vault key.

Protect the vault recovery password or downloaded recovery-code file. Browser data can be cleared, and there is no recovery service for these secrets.

## Google Drive encrypted backup

The vault gear contains manual **Backup Vault now** and **Restore Vault from backup** controls using Google Drive's hidden `appDataFolder`. CircleSignal requests only the `https://www.googleapis.com/auth/drive.appdata` scope. The restore control is disabled unless exactly one backup is present. The uploaded JSON envelope contains the already-encrypted vault record, an explicit `lastBackedUpAt` timestamp, and cryptographic metadata; it does not contain the recovery secret, an unwrapped vault key, plaintext channel contents, context values, or plaintext contact photos.

To enable the controls for a deployment:

1. In Google Cloud, enable the Google Drive API and configure the OAuth consent screen.
2. Create an OAuth 2.0 **Web application** client.
3. Add `https://noddson.github.io` as an authorized JavaScript origin for GitHub Pages. Add `http://localhost:4173` for local development.
4. Put the public client ID in `google-drive-config.js`. Do not add a client secret; browser applications cannot keep one confidential.

Access tokens are held only in page memory and are discarded when the vault securely locks. The Google Account permission remains granted so reconnecting does not require repeated consent; it can be revoked from Google Account controls. Backups are never automatic. A backup updates the one known CircleSignal app-data file; duplicates stop the operation rather than allowing an ambiguous overwrite. Restore downloads and strictly validates the encrypted record before showing a destructive confirmation, then replaces—never merges—the local browser vault and requires the restored vault's recovery password, recovery code, or compatible device credential to unlock it.

## Trust models

- Mutual time-based and counter-based channels store the same secret on both devices. New pairs use HMAC-SHA-256 with 256-bit secrets. Existing mutual pairs keep HMAC-SHA-1 for compatibility until both devices replace the pair.
- One-way proof gives the prover a private hash-chain seed and the verifier only the current anchor. An accepting verifier advances its own local anchor so that same state rejects the phrase afterward. State rollback or replacement can undo that protection. Proofs require 5 to 10 words.
- New word codes and proof phrases use dictionary 2, the [18,325-entry AgileWords list](THIRD_PARTY_NOTICES.md#1password-agilewords). Each word adds about 14.16 bits of displayed code space. The strength selector rounds down to 84 bits for a six-word code. Both devices need the updated app to pair a new word channel.
- Existing channels and setup codes keep the original 2,048-word BIP-39 dictionary and 11-bit encoding. Older vault entries without a dictionary marker also use this original format. To change dictionaries for an existing relationship, create a new channel together.
- Context is an optional shared secret fixed by the creator. For new channels, PBKDF2-HMAC-SHA-256 (600,000 rounds) derives a key with a separate random salt for each device. HMAC-SHA-256 derives the mask that CircleSignal XORs with that device’s secret, seed, or anchor. The context stays in page memory. Setup codes and vault entries carry the salt and masked channel material.
- Both people re-enter the context when generating or checking a code or proof. Omitting a configured context or entering the same incorrect value produces unrelated results. Short displayed codes can still match by chance.
- A context is closer to an additional secret than a public cryptographic salt. Use a strong, memorable value if relying on it: someone with setup material and an observed valid code may be able to test context guesses offline.
- Human-facing letters-and-numbers codes use Crockford Base32 (`0123456789ABCDEFGHJKMNPQRSTVWXYZ`). Internal shared secrets continue to use RFC 4648 Base32. When normalizing entered codes, `O` is accepted as `0`, while `I` and `L` are accepted as `1`.

Mutual and one-way options use the same raw displayed-entropy classifications:

| Entropy | Classification |
| ------: | -------------- |
| 110 bits | **Legendary** |
| 99 bits | **Fantastic** |
| 88 bits | **Excellent** |
| 77 bits | **Great** |
| 66 bits | **Strong** |
| 55 bits | **Good** |
| 44 bits | **OK** |
| 33 bits | **Mediocre** |
| 26 bits | **Poor** |
| 19 bits | **Weak** |
| 13 bits | **Very Weak** |

For entropy values between listed anchors, the classification uses the greatest threshold the option meets. These labels do not measure the entropy of the underlying shared secret or determine whether a request is safe.

The green details card beneath each strength selector gives the qualitative rating, exact number of possible values, and an illustrative average and exhaustive search time at 20 billion trials per second. This is a fixed high-end-GPU-class scenario, not a prediction. For one-way proofs, offline search is relevant if the verifier anchor is exposed. For mutual codes, enumerating the displayed code space does not recover the shared secret because an observed code does not provide an offline correctness test.

## Browser security policy

- The application, password generator and privacy policy enforce a restrictive Content Security Policy before loading any resources and send no referrer information on outbound navigation. The generator allows only local scripts, styles and images, and blocks network API calls and form submissions.
- `_headers` defines the complete response-header policy for header-capable static hosts or reverse proxies, including clickjacking protection, MIME-sniffing protection, browser-feature restrictions, cross-origin opener/resource policies, and HSTS.
- GitHub Pages supplies HTTPS/HSTS but does not apply repository `_headers` files. On the current GitHub Pages deployment, the CSP and referrer policy are enforced through HTML metadata; the remaining response-only controls require a header-capable host or proxy in front of the site.

## Deployment dependency controls

- `package-lock.json` fixes npm dependency archives by exact version, registry URL, and integrity hash. CI installs that lockfile with lifecycle scripts disabled, audits high-severity vulnerabilities, and does not install dependencies in the deployment job.
- Every third-party GitHub Action is pinned to a full commit SHA. Checkout does not persist workflow credentials, the runner and Node release are fixed, and a regression test rejects mutable Action references or weakened install settings.
- Dependabot checks npm and GitHub Actions dependencies weekly. Updates still require the normal validation job before deployment.

## Test

```bash
npm run check
```
