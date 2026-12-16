import 'package:material_ui/material_ui.dart';

import 'models/report.dart';

/// An extra card on the home page (e.g. "Sign in", "Your saved reports").
class HomeAction {
  const HomeAction({
    required this.icon,
    required this.title,
    required this.body,
    required this.onTap,
  });
  final IconData icon;
  final String title;
  final String body;
  final void Function(BuildContext context) onTap;
}

/// An extra tab on a report (e.g. "Live proof", "Attestation").
/// Return null from [build] to hide the tab for a given report.
class ReportTab {
  const ReportTab(
      {required this.label, required this.icon, required this.build});
  final String label;
  final IconData icon;
  final Widget? Function(BuildContext context, AssureReport report) build;
}

/// Everything an embedding app can change without forking.
///
/// The public default (`lib/main.dart`) uses `const CodeAssureConfig()`.
/// A product built on code-assure (for example the official
/// assure.nivilabs.ai) depends on this package and passes its own config:
/// its name and brand, extra home cards, extra report tabs, and a shell
/// around the whole app (splash, sign-in, analytics consent).
///
/// Self-hosted copies must use their own [productName]: see TRADEMARKS.md.
class CodeAssureConfig {
  const CodeAssureConfig({
    this.productName = 'Code-Assure',
    this.badge = 'OPEN SOURCE',
    this.tagline = 'Proof-backed assurance for AI-built apps.',
    this.publisher = 'code-assure',
    this.extraHomeActions = const [],
    this.extraReportTabs = const [],
    this.shellBuilder,
    this.theme,
    this.showSamples = true,
  });

  final String productName;

  /// Small pill next to the name (e.g. 'PREVIEW', 'SELF-HOSTED'); '' hides it.
  final String badge;
  final String tagline;

  /// Shown in the footer next to the build number.
  final String publisher;
  final List<HomeAction> extraHomeActions;
  final List<ReportTab> extraReportTabs;

  /// Wraps the home screen: splash, sign-in gate, consent banner...
  final Widget Function(BuildContext context, Widget home)? shellBuilder;

  /// Replaces the default dark theme.
  final ThemeData? theme;

  /// Show the fictional sample report and portfolio cards.
  final bool showSamples;
}

/// Makes the config available to every screen.
class CodeAssureScope extends InheritedWidget {
  const CodeAssureScope(
      {super.key, required this.config, required super.child});
  final CodeAssureConfig config;

  static CodeAssureConfig of(BuildContext context) =>
      context.dependOnInheritedWidgetOfExactType<CodeAssureScope>()?.config ??
      const CodeAssureConfig();

  @override
  bool updateShouldNotify(CodeAssureScope old) => old.config != config;
}
