import 'dart:convert';
import 'dart:io';

import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:code_assure_app/code_assure_app.dart' as ca;
import 'package:code_assure_app/models/report.dart';
import 'package:code_assure_app/screens/finding_detail.dart';
import 'package:code_assure_app/screens/report_screen.dart';
import 'package:code_assure_app/theme/colors.dart';
import 'package:code_assure_app/theme/theme_mode.dart';

AssureReport _load(String name) => AssureReport.parse(
    jsonDecode(File('assets/reports/$name.json').readAsStringSync())
        as Map<String, dynamic>);

void _wide(WidgetTester t) {
  t.view.physicalSize = const Size(1400, 1000);
  t.view.devicePixelRatio = 1;
  addTearDown(t.view.reset);
}

void main() {
  test('findings carry a category; some carry code context', () {
    final r = _load('acmehr_initial');
    expect(r.findings.every((f) => categories.containsKey(f.category)), isTrue);
    final inj = r.findings
        .firstWhere((f) => f.cls == 'A9' && f.title.contains('shell'));
    expect(inj.category, 'trust');
    final (start, lines) = inj.context!;
    expect(
        lines[inj.line! - start], contains(r'${{ github.event.issue.title }}'));
  });

  testWidgets('a finding filed as a GitHub issue shows its issue number',
      (tester) async {
    _wide(tester);
    final r = _load('acmehr_initial');
    final i = r.findings.indexWhere((f) => f.ticket != null);
    final (repo, n, _) = r.findings[i].ticket!;
    expect(r.findings.where((f) => f.ticket == null), isNotEmpty);
    await tester.pumpWidget(MaterialApp(
        home: FindingDetail(report: r, items: r.findings, index: i)));
    await tester.pumpAndSettle();
    expect(find.text('Issue #$n'), findsOneWidget);
    expect(find.textContaining('$repo#$n'), findsOneWidget);
    expect(
        find.textContaining('${r.findings[i].id} → issue #$n'), findsOneWidget);
  });

  testWidgets('detail: prev/next buttons and arrow keys, code context shown',
      (tester) async {
    _wide(tester);
    final r = _load('acmehr_initial');
    final fs = r.findings;
    final start = fs.indexWhere((f) => f.context != null);
    await tester.pumpWidget(
        MaterialApp(home: FindingDetail(report: r, items: fs, index: start)));
    await tester.pumpAndSettle();
    expect(find.textContaining('Finding ${start + 1} of ${fs.length}'),
        findsOneWidget);
    expect(
        find.textContaining(fs[start].context!.$2.first.trim()), findsWidgets);

    await tester.tap(find.byTooltip('Next finding (→)'));
    await tester.pumpAndSettle();
    expect(find.text(fs[start + 1].title), findsWidgets);

    await tester.sendKeyEvent(LogicalKeyboardKey.arrowLeft);
    await tester.pumpAndSettle();
    expect(find.text(fs[start].title), findsWidgets);
    expect(tester.takeException(), isNull);
  });

  testWidgets('findings tab filters by category', (tester) async {
    _wide(tester);
    final r = _load('acmehr_initial');
    await tester.pumpWidget(MaterialApp(home: ReportScreen(report: r)));
    await tester.tap(find.text('Findings'));
    await tester.pumpAndSettle();
    final trust = r.findings.where((f) => f.category == 'trust').toList();
    await tester.tap(find.text('Trust (${trust.length})'));
    await tester.pumpAndSettle();
    for (final f in r.findings) {
      expect(find.text(f.title),
          f.category == 'trust' ? findsWidgets : findsNothing,
          reason: f.title);
    }
  });

  testWidgets('top bar: samples menu, theme switch, about; text selectable',
      (tester) async {
    _wide(tester);
    await tester.pumpWidget(const ca.CodeAssureApp());
    await tester.pumpAndSettle();
    expect(find.byType(SelectionArea), findsOneWidget);
    // samples live in the top bar, not as home cards
    expect(find.text('Sample report'), findsNothing);
    await tester.tap(find.byTooltip('Sample reports (fictional apps)'));
    await tester.pumpAndSettle();
    expect(find.text('Sample report'), findsOneWidget);
    expect(find.text('Sample portfolio'), findsOneWidget);
    await tester.tapAt(const Offset(10, 990));
    await tester.pumpAndSettle();

    final before = AppColors.light;
    await tester.tap(find.byTooltip(before ? 'Dark mode' : 'Light mode'));
    await tester.pumpAndSettle();
    expect(AppColors.light, !before);
    expect(Theme.of(tester.element(find.text('What this site is'))).brightness,
        before ? Brightness.dark : Brightness.light);
    lightMode.value = before;
    await tester.pumpAndSettle();

    await tester.tap(find.byTooltip('Menu'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('About'));
    await tester.pumpAndSettle();
    expect(find.textContaining('never uploaded'), findsWidgets);
    expect(tester.takeException(), isNull);
  });
}
