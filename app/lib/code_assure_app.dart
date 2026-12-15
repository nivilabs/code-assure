/// Public API of the code-assure report viewer.
///
/// ```dart
/// import 'package:code_assure_app/code_assure_app.dart';
///
/// void main() => runApp(CodeAssureApp(
///       config: CodeAssureConfig(
///         productName: 'Acme Assure',   // self-hosted copies use their own name
///         extraReportTabs: [ ... ],
///       ),
///     ));
/// ```
library;

export 'app.dart' show CodeAssureApp;
export 'config.dart';
export 'models/portfolio.dart';
export 'models/report.dart';
export 'screens/portfolio_screen.dart' show PortfolioScreen;
export 'screens/report_screen.dart' show ReportScreen;
export 'services/report_loader.dart' show ReportLoader;
export 'theme/colors.dart';
export 'widgets/common.dart';
export 'widgets/score_help.dart' show showScoreHelp, HelpIcon, HelpLabel;
