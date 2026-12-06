# `@mrjoshida/auth-edge`

Zero-dependency, Web Crypto (`crypto.subtle`) HMAC-SHA256 JWT signing/verification, cookie/Bearer extraction, and trusted redirect validation for Cloudflare Workers, Cloudflare Pages Functions, and standard edge/Node runtimes.

## Features

- **`signJWT` / `verifyJWT`**: Constant-time `crypto.subtle` HMAC-SHA256 signing & verification with UTF-8 safe chunked Base64URL encoding, strict Base64URL token grammar (rejects embedded whitespace/CRLF), explicit `alg === 'HS256'` check, and mandatory finite `exp` validation.
- **`verifyMemberJWT`**: Claim-boundary helper enforcing member identity semantics (rejects `type === 'guest'`, `sso === true` by default, forbidden audiences such as downstream service tokens, optional issuer/audience allowlists handling RFC 7519 scalar and array `aud`, and required `email` by default).
- **`verifyGuestJWT`**: Guest-pass verification enforcing `type === 'guest'`, blocking forbidden audiences, and optionally validating scoped string claims (e.g., stream ID or room name).
- **`hasAudience`**: Scalar + array RFC 7519 `aud` helper.
- **`parseCookies` / `getCookie` / `extractAuthToken`**: Edge-safe cookie and `Authorization: Bearer` extractors.
- **`resolveTrustedReturnTo`**: Open-redirect-resistant URL normalizer enforcing scheme allowlists, host/subdomain allowlists, and credential/backslash/protocol-relative rejection.
