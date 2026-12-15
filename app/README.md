# code_assure_app

The code-assure report viewer: Flutter for web, Android and iOS.

* **Run it:** `flutter run -d chrome`, or `flutter build web --release` and host `build/web/` anywhere ([../SELF_HOSTING.md](../SELF_HOSTING.md)).
* **Embed it:** depend on this package and run `CodeAssureApp(config: CodeAssureConfig(...))` with your own name, extra home cards, extra report tabs and a shell (splash, sign-in). See `lib/config.dart`.

Reports are read in browser memory only and never uploaded.
