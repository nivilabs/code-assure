// code-assure web report viewer: the default, self-hostable app.
// Builds to static files (flutter build web) that any static host can serve;
// see SELF_HOSTING.md. Products built on code-assure import
// package:code_assure_app/code_assure_app.dart instead and pass a config.

import 'package:material_ui/material_ui.dart';

import 'app.dart';

void main() => runApp(const CodeAssureApp());
