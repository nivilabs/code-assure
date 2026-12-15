# Self-hosting the web app

The code-assure web app is a static site: `flutter build web` produces plain files in `app/build/web/` that any static host can serve. There's no backend and no database. Reports are opened from the user's own disk and read in browser memory only.

> **Use your own name.** Self-hosted copies must not be called "Code-Assure" or "Nivi Assure" ([TRADEMARKS.md](TRADEMARKS.md)). Set `productName` (below) and replace the icons in `app/web/icons/` and `app/web/favicon.png`.

## 1. Build

```bash
cd app
flutter pub get
flutter test
flutter build web --release \
  --dart-define=BUILD_NUM=1 --dart-define=BUILD_SHA=$(git rev-parse --short HEAD)
```

## 2. Brand it

Edit `app/lib/main.dart`:

```dart
void main() => runApp(const CodeAssureApp(
      config: CodeAssureConfig(
        productName: 'Acme Assure',
        badge: 'SELF-HOSTED',
        publisher: 'Acme Security',
      ),
    ));
```

Also update `<title>` and the meta tags in `app/web/index.html`, and `name` in `app/web/manifest.json`.

## 3. Host it

Ready-made configs are in [`hosting/`](hosting/). Each sets the same security headers (frame protection, nosniff, HSTS, referrer policy, a structural CSP) and the single-page-app fallback.

| Host | Config | Deploy |
|---|---|---|
| Cloudflare Workers | [`hosting/cloudflare/wrangler.toml`](hosting/cloudflare/wrangler.toml) → `app/wrangler.toml` | `npx wrangler deploy` (headers from `app/web/_headers`) |
| Firebase Hosting | [`hosting/firebase/firebase.json`](hosting/firebase/firebase.json) → `app/firebase.json` | `firebase deploy --only hosting` |
| Netlify | [`hosting/netlify/netlify.toml`](hosting/netlify/netlify.toml) → `app/netlify.toml` | `netlify deploy --prod --dir build/web` |
| Vercel | [`hosting/vercel/vercel.json`](hosting/vercel/vercel.json) → `app/vercel.json` | `vercel deploy --prod` |
| nginx / any server | [`hosting/nginx/code-assure.conf`](hosting/nginx/code-assure.conf) | copy `build/web/` to the web root |
| GitHub Pages | build with `--base-href /<repo>/` | push `build/web` to `gh-pages`. Note: Pages can't set custom headers |

Run code-assure on your own deployment config afterwards: it checks these headers and settings too.

## 4. Deploy from CI (optional)

Deploy from a protected branch through a GitHub **environment with required reviewers**, pin third-party actions to commit SHAs, and give the workflow `permissions: contents: read`. A deploy token should have only the permissions the deploy uses and should expire. code-assure's own rules flag each of these if missed.

## 5. Embed instead of fork

To add your own features (sign-in, saved reports, extra report tabs), don't fork the screens. Depend on the package and pass a config:

```yaml
# your_app/pubspec.yaml
dependencies:
  code_assure_app:
    git:
      url: https://github.com/nivilabs/code-assure.git
      ref: v0.2.0
      path: app
```

```dart
import 'package:code_assure_app/code_assure_app.dart';

void main() => runApp(CodeAssureApp(
      config: CodeAssureConfig(
        productName: 'Acme Assure',
        extraHomeActions: [HomeAction(icon: Icons.login, title: 'Sign in', body: '…', onTap: (c) {/* … */})],
        extraReportTabs: [ReportTab(label: 'Live proof', icon: Icons.science, build: (c, r) => null)],
        shellBuilder: (context, home) => home, // splash, sign-in gate, consent…
      ),
    ));
```

This is exactly how the official https://assure.nivilabs.ai is built.
