import 'package:material_ui/material_ui.dart';

import '../models/portfolio.dart';
import '../models/report.dart';
import '../screens/portfolio_screen.dart';
import '../screens/report_screen.dart';
import 'report_loader.dart';

/// Opens one report (a picked file or a bundled sample) on top of the current screen.
Future<void> openReport(
    BuildContext context, Future<AssureReport?> Function() load) async {
  try {
    final report = await load();
    if (report == null || !context.mounted) return;
    Navigator.of(context)
        .push(MaterialPageRoute(builder: (_) => ReportScreen(report: report)));
  } catch (e) {
    if (!context.mounted) return;
    ScaffoldMessenger.of(context)
        .showSnackBar(SnackBar(content: Text('Could not open report: $e')));
  }
}

/// Opens several reports side by side: picked files, or the fictional sample set.
Future<void> openPortfolio(BuildContext context, {bool demo = false}) async {
  try {
    final List<AssureReport> reports;
    var skipped = <String>[];
    if (demo) {
      reports = await ReportLoader.demoPortfolio();
    } else {
      final picked = await ReportLoader.pickFiles();
      if (picked == null) return;
      reports = picked.$1;
      skipped = picked.$2;
    }
    if (!context.mounted) return;
    if (skipped.isNotEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(
          content: Text(
              'Skipped (not a code-assure report): ${skipped.join(", ")}')));
    }
    Navigator.of(context).push(MaterialPageRoute(
        builder: (_) => PortfolioScreen(
              portfolio: Portfolio(reports),
              title: demo ? 'Sample portfolio (fictional apps)' : null,
            )));
  } catch (e) {
    if (!context.mounted) return;
    ScaffoldMessenger.of(context)
        .showSnackBar(SnackBar(content: Text('Could not open reports: $e')));
  }
}
