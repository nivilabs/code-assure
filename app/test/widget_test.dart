import 'dart:convert';
import 'dart:io';

import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:code_assure_app/code_assure_app.dart' as ca;
import 'package:code_assure_app/models/portfolio.dart';
import 'package:code_assure_app/models/report.dart';
import 'package:code_assure_app/screens/portfolio_screen.dart';
import 'package:code_assure_app/screens/report_screen.dart';
import 'package:code_assure_app/widgets/score_help.dart';

AssureReport _load(String name) => AssureReport.parse(
    jsonDecode(File('assets/reports/$name.json').readAsStringSync())
        as Map<String, dynamic>);

void main() {
  test('demo report parses and keeps the proof rule', () {
    final r = _load('acmehr_initial');
    expect(r.grade, 'F');
    expect(r.findings, isNotEmpty);
    for (final f in r.findings) {
      if (f.severity == 'critical' || f.severity == 'high') {
        expect(f.proof, 'proven');
      }
    }
    expect(r.topRisks.first.severity, 'critical');
  });

  test('rejects non-report JSON', () {
    expect(
        () => AssureReport.parse({'schema': 'other'}), throwsFormatException);
  });

  testWidgets('report screen renders every tab', (tester) async {
    tester.view.physicalSize = const Size(1400, 1000);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    final r = _load('acmehr_retest');
    await tester.pumpWidget(MaterialApp(home: ReportScreen(report: r)));
    for (final tab in [
      'Executive',
      'Root causes',
      'Findings',
      'Architecture',
      'Governance',
      'Compliance',
      'Re-test'
    ]) {
      await tester.tap(find.text(tab));
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull, reason: tab);
    }
  });

  test('portfolio keeps newest per app and only capped findings to verify', () {
    final p = Portfolio([
      for (final k in [
        'acmehr_initial',
        'acmehr_retest',
        'portfolio_ledgerly',
        'portfolio_clinicq',
        'portfolio_shoplite'
      ])
        _load(k)
    ]);
    expect(p.apps, 4);
    expect(p.reports.first.score <= p.reports.last.score, isTrue);
    expect(p.reports.firstWhere((r) => r.name.startsWith('AcmeHR')).grade, 'B');
    expect(p.verifyNext, isNotEmpty);
    for (final v in p.verifyNext) {
      expect(v.finding.proof, isNot('proven'));
    }
  });

  for (final size in [const Size(1400, 1000), const Size(390, 844)]) {
    testWidgets('portfolio dashboard renders at ${size.width}px',
        (tester) async {
      tester.view.physicalSize = size;
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      final p = Portfolio([
        for (final k in [
          'acmehr_initial',
          'portfolio_ledgerly',
          'portfolio_clinicq',
          'portfolio_shoplite'
        ])
          _load(k)
      ]);
      await tester.pumpWidget(MaterialApp(home: PortfolioScreen(portfolio: p)));
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
      final clinic = find.text('ClinicQ Booking (fictional demo)').first;
      await tester.ensureVisible(clinic);
      await tester.pumpAndSettle();
      await tester.tap(clinic);
      await tester.pumpAndSettle();
      expect(find.byType(ReportScreen), findsOneWidget);
      await tester.pageBack();
      await tester.pumpAndSettle();
      for (final section in [
        'Systemic root causes',
        'Governance controls by app'
      ]) {
        await tester.scrollUntilVisible(find.text(section), 300,
            scrollable: find.byType(Scrollable).first);
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull, reason: section);
      }
    });
  }

  test('score help matches the scanner grading (grade.py)', () {
    final py = File('../scanner/code_assure/grade.py').readAsStringSync();
    num pyNum(String name) =>
        num.parse(RegExp('^$name = ([0-9.]+)', multiLine: true)
            .firstMatch(py)!
            .group(1)!);
    expect(scoreLowCap, pyNum('LOW_CAP'));
    expect(scoreGapPenalty, pyNum('GAP_PENALTY'));
    for (final e in scorePenalty.entries) {
      expect(py, contains('"${e.key}": ${e.value}'), reason: e.key);
    }
    for (final e in scoreConfidence.entries) {
      final v = e.value == 1 ? '1.0' : '${e.value}';
      expect(py, contains('"${e.key}": $v'), reason: e.key);
    }
    for (final (floor, letter) in scoreBands) {
      expect(py, contains('($floor, "$letter")'), reason: letter);
    }
  });

  testWidgets('portfolio columns are labelled and explained', (tester) async {
    tester.view.physicalSize = const Size(1400, 1000);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    final p = Portfolio([
      for (final k in ['acmehr_initial', 'portfolio_ledgerly']) _load(k)
    ]);
    await tester.pumpWidget(MaterialApp(home: PortfolioScreen(portfolio: p)));
    await tester.pumpAndSettle();
    for (final label in [
      'GRADE',
      'APP',
      'SCORE',
      'FINDINGS  C · H · M · L · TO VERIFY',
      'TOP ROOT CAUSE'
    ]) {
      expect(find.byWidgetPredicate((w) => w is HelpLabel && w.text == label),
          findsOneWidget,
          reason: label);
    }
    // Every "?" in view opens its definition and links to the full explainer.
    await tester.tap(find.byType(HelpIcon).first);
    await tester.pumpAndSettle();
    expect(find.byType(AlertDialog), findsOneWidget);
    await tester.tap(find.text('How scores work').last);
    await tester.pumpAndSettle();
    expect(find.text('4 · Worked example'), findsOneWidget);
    expect(tester.takeException(), isNull);
    // Every help topic has a non-empty definition.
    for (final t in helpTopics.values) {
      expect(t.$2.length, greaterThan(40), reason: t.$1);
    }
  });

  testWidgets('score explainer fits a phone', (tester) async {
    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    await tester.pumpWidget(MaterialApp(
        home: Builder(
            builder: (c) => Scaffold(
                body: TextButton(
                    onPressed: () => showScoreHelp(c),
                    child: const Text('open'))))));
    await tester.tap(find.text('open'));
    await tester.pumpAndSettle();
    expect(find.text('How scores work'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('embedding app can rebrand and add cards, tabs and a shell',
      (tester) async {
    tester.view.physicalSize = const Size(1400, 1000);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    var tapped = false;
    await tester.pumpWidget(ca.CodeAssureApp(
      config: ca.CodeAssureConfig(
        productName: 'Acme Assure',
        badge: 'SELF-HOSTED',
        publisher: 'Acme',
        showSamples: false,
        extraHomeActions: [
          ca.HomeAction(
              icon: Icons.login,
              title: 'Sign in',
              body: 'Your saved reports.',
              onTap: (_) => tapped = true),
        ],
        extraReportTabs: [
          ca.ReportTab(
              label: 'Live proof',
              icon: Icons.science,
              build: (_, r) => r.grade == 'F' ? const Text('proof!') : null),
        ],
        shellBuilder: (_, home) => Stack(children: [home, const Text('SHELL')]),
      ),
    ));
    await tester.pumpAndSettle();
    expect(find.text('Acme Assure'), findsOneWidget);
    expect(find.text('SELF-HOSTED'), findsOneWidget);
    expect(find.text('SHELL'), findsOneWidget);
    expect(find.text('Sample report'), findsNothing);
    await tester.scrollUntilVisible(find.text('Sign in'), 300,
        scrollable: find.byType(Scrollable).first);
    await tester.tap(find.text('Sign in'));
    expect(tapped, isTrue);

    // Extra tab shows only when its builder returns a widget.
    final scope = ca.CodeAssureConfig(extraReportTabs: [
      ca.ReportTab(
          label: 'Live proof',
          icon: Icons.science,
          build: (_, r) => r.grade == 'F' ? const Text('proof!') : null),
    ]);
    for (final (name, shown) in [
      ('acmehr_initial', true),
      ('acmehr_retest', false)
    ]) {
      await tester.pumpWidget(MaterialApp(
          home: ca.CodeAssureScope(
              config: scope, child: ReportScreen(report: _load(name)))));
      await tester.pumpAndSettle();
      expect(find.text('Live proof'), shown ? findsOneWidget : findsNothing,
          reason: name);
    }
  });
}
