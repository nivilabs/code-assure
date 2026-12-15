import 'dart:convert';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/services.dart';

import '../models/report.dart';

/// Reports are read in memory only: nothing a user opens leaves their device.
/// A real report is a vulnerability map; it must never sit on a public host.
class ReportLoader {
  static const demos = {
    'acmehr_initial': 'assets/reports/acmehr_initial.json',
    'acmehr_retest': 'assets/reports/acmehr_retest.json',
  };

  /// Fictional apps for the sample portfolio dashboard.
  static const portfolioDemos = [
    'acmehr_initial',
    'portfolio_ledgerly',
    'portfolio_clinicq',
    'portfolio_shoplite',
  ];

  static Future<List<AssureReport>> demoPortfolio() async => [
        for (final k in portfolioDemos)
          AssureReport.parse(jsonDecode(await _asset('assets/reports/$k.json'))
              as Map<String, dynamic>)
      ];

  /// Bundled sample reports load as `assets/...` when this package is the app,
  /// and as `packages/code_assure_app/assets/...` when it is a dependency.
  static Future<String> _asset(String path) async {
    final pkg = 'packages/code_assure_app/$path';
    final listed = (await AssetManifest.loadFromAssetBundle(rootBundle))
        .listAssets()
        .contains(pkg);
    return rootBundle.loadString(listed ? pkg : path);
  }

  static Future<AssureReport> demo(String key) async {
    final text = await _asset(demos[key]!);
    return AssureReport.parse(jsonDecode(text) as Map<String, dynamic>);
  }

  /// Returns null if the user cancelled.
  static Future<AssureReport?> pickFile() async {
    final res = await FilePicker.platform.pickFiles(
      type: FileType.custom,
      allowedExtensions: const ['json'],
      withData: true,
    );
    final bytes = res?.files.single.bytes;
    if (bytes == null) return null;
    final decoded = jsonDecode(utf8.decode(bytes));
    if (decoded is! Map<String, dynamic>) {
      throw const FormatException('The file is not a JSON object.');
    }
    return AssureReport.parse(decoded);
  }

  /// Several reports at once for the portfolio dashboard. Returns null if
  /// the user cancelled; otherwise the reports and the names of skipped files.
  static Future<(List<AssureReport>, List<String>)?> pickFiles() async {
    final res = await FilePicker.platform.pickFiles(
      type: FileType.custom,
      allowedExtensions: const ['json'],
      allowMultiple: true,
      withData: true,
    );
    if (res == null || res.files.isEmpty) return null;
    final out = <AssureReport>[];
    final bad = <String>[];
    for (final f in res.files) {
      try {
        final decoded = jsonDecode(utf8.decode(f.bytes!));
        out.add(AssureReport.parse(decoded as Map<String, dynamic>));
      } catch (_) {
        bad.add(f.name);
      }
    }
    if (out.isEmpty) {
      throw FormatException(
          'None of the files is a code-assure report: ${bad.join(", ")}');
    }
    return (out, bad);
  }
}
