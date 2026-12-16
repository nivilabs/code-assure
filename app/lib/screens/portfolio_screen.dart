import 'package:material_ui/material_ui.dart';
import '../theme/colors.dart';

import '../models/portfolio.dart';
import '../models/report.dart';
import '../theme/responsive.dart';
import '../widgets/common.dart';
import '../widgets/top_bar.dart';
import '../widgets/score_help.dart';
import 'finding_detail.dart';
import 'report_screen.dart';

/// Portfolio dashboard: every app's latest report side by side, for the
/// CIO/CTO question "where are we exposed, and what is systemic?".
/// Reports are held in memory only.
const _privacy =
    'The report files were read in memory. Nothing was uploaded; closing the tab forgets them.';

class PortfolioScreen extends StatelessWidget {
  const PortfolioScreen({super.key, required this.portfolio, this.title});
  final Portfolio portfolio;
  final String? title;

  @override
  Widget build(BuildContext context) {
    final p = portfolio;
    final compact = isCompact(context);
    // Text on this page can be selected and copied.
    return SelectionArea(
        child: Scaffold(
      appBar: AppBar(
        titleSpacing: 0,
        title: TopBarTitle(
            title: title ?? 'Portfolio',
            subtitle: '${p.apps} apps · security posture side by side'),
        actions: topBarActions(context, leading: [
          Padding(
            padding: const EdgeInsets.only(right: 4),
            child: Center(
              child: compact
                  ? Tooltip(
                      message: _privacy,
                      child: Icon(Icons.lock_outline, color: AppColors.good))
                  : Pill('IN THIS BROWSER ONLY',
                      color: AppColors.good, tooltip: _privacy),
            ),
          ),
        ]),
      ),
      body: Align(
        alignment: Alignment.topCenter,
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 1180),
          child: ListView(
            padding: EdgeInsets.all(compact ? 12 : 24),
            children: [
              _Kpis(p),
              const SizedBox(height: 14),
              _AppsTable(p),
              _RootCauses(p),
              if (p.verifyNext.isNotEmpty) _VerifyNext(p),
              _GapMatrix(p),
              Padding(
                padding: EdgeInsets.only(top: 4, bottom: 24),
                child: Text(
                  'Scores use the same grading as each report (severity × confidence; a proven Critical caps at D). '
                  'The average is a plain mean of the scores and ignores those caps. If several files are the same app, '
                  'only the newest is shown.',
                  style: TextStyle(color: AppColors.textDisabled, fontSize: 12),
                ),
              ),
            ],
          ),
        ),
      ),
    ));
  }
}

// ------------------------------------------------------------ KPI tiles

class _Kpis extends StatelessWidget {
  const _Kpis(this.p);
  final Portfolio p;

  @override
  Widget build(BuildContext context) {
    final c = p.counts;
    final avg = p.averageScore;
    final tiles = [
      _Tile('Apps assessed', '${p.apps}', _gradeSpread(p.grades),
          Icons.apps_outlined, null,
          help: 'apps_assessed'),
      _Tile(
          'Average score',
          avg.toStringAsFixed(0),
          'about a ${gradeForScore(avg)} on average',
          Icons.speed,
          gradeColor(gradeForScore(avg)),
          help: 'average'),
      _Tile(
          'Proven Critical / High',
          '${p.provenSevere}',
          p.provenSevere == 0
              ? 'nothing blocks shipping'
              : '${c['critical']} critical · ${c['high']} high: fix first',
          p.provenSevere == 0
              ? Icons.check_circle_outline
              : Icons.error_outline,
          p.provenSevere == 0 ? AppColors.good : severityColor('critical'),
          help: 'proven_severe'),
      _Tile(
          'Verify next',
          '${p.verifyNext.length}',
          'could be Critical/High, not yet proven',
          Icons.help_outline,
          p.verifyNext.isEmpty ? null : AppColors.purple,
          help: 'verify'),
      _Tile('Medium / Low', '${c['medium']} / ${c['low']}',
          'open findings across all apps', Icons.list_alt, null,
          help: 'medium_low'),
    ];
    return LayoutBuilder(builder: (context, box) {
      final cols = box.maxWidth > 1000
          ? 5
          : box.maxWidth > 560
              ? 3
              : 2;
      final w = (box.maxWidth - (cols - 1) * 12) / cols;
      return Wrap(spacing: 12, runSpacing: 12, children: [
        for (final t in tiles) SizedBox(width: w, child: t),
      ]);
    });
  }

  static String _gradeSpread(Map<String, int> g) => [
        for (final k in ['A', 'B', 'C', 'D', 'F'])
          if ((g[k] ?? 0) > 0) '${g[k]}×$k'
      ].join(' · ');
}

class _Tile extends StatelessWidget {
  const _Tile(this.label, this.value, this.sub, this.icon, this.accent,
      {this.help});
  final String label;
  final String value;
  final String sub;
  final IconData icon;
  final Color? accent;
  final String? help;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: AppColors.bgElevated,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(
            color: (accent ?? AppColors.cyan).withValues(alpha: 0.3)),
      ),
      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Row(children: [
          Icon(icon, size: 16, color: accent ?? AppColors.textSecondary),
          const SizedBox(width: 6),
          Expanded(
              child: Text(label,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                      fontSize: 12.5, color: AppColors.textSecondary))),
          if (help != null) HelpIcon(help!, size: 14),
        ]),
        const SizedBox(height: 6),
        Text(value,
            style: const TextStyle(
                fontSize: 30, fontWeight: FontWeight.w800, height: 1.1)),
        const SizedBox(height: 4),
        Text(sub,
            maxLines: 2,
            overflow: TextOverflow.ellipsis,
            style: TextStyle(
                fontSize: 12, color: AppColors.textSecondary, height: 1.3)),
      ]),
    );
  }
}

// ------------------------------------------------------------ Apps table

class _AppsTable extends StatelessWidget {
  const _AppsTable(this.p);
  final Portfolio p;

  @override
  Widget build(BuildContext context) {
    final compact = isCompact(context);
    return SectionCard(
      title: 'Apps by score (worst first)',
      trailing: TextButton.icon(
        onPressed: () => showScoreHelp(context),
        icon: const Icon(Icons.calculate_outlined, size: 16),
        label: const Text('How scores work'),
      ),
      child: Column(children: [
        _AppsHeader(compact: compact),
        for (final r in p.reports) _AppRow(r, p, compact: compact),
        if (!compact)
          Padding(
            padding: EdgeInsets.only(top: 8),
            child: Align(
              alignment: Alignment.centerRight,
              child: Text('Tap an app to open its full report',
                  style:
                      TextStyle(fontSize: 12, color: AppColors.textDisabled)),
            ),
          ),
      ]),
    );
  }
}

/// Column labels with "?" definitions; widths match [_AppRow].
class _AppsHeader extends StatelessWidget {
  const _AppsHeader({required this.compact});
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final children = compact
        ? const [
            SizedBox(width: 72, child: HelpLabel('GRADE', 'grade')),
            Expanded(child: HelpLabel('APP · SCORE · FINDINGS', 'score')),
          ]
        : const [
            SizedBox(width: 72, child: HelpLabel('GRADE', 'grade')),
            Expanded(flex: 4, child: HelpLabel('APP', 'app')),
            SizedBox(width: 12),
            SizedBox(width: 150, child: HelpLabel('SCORE', 'score')),
            SizedBox(width: 16),
            Expanded(
                flex: 4,
                child:
                    HelpLabel('FINDINGS  C · H · M · L · TO VERIFY', 'counts')),
            SizedBox(width: 12),
            Expanded(flex: 3, child: HelpLabel('TOP ROOT CAUSE', 'rootcause')),
            SizedBox(width: 24),
          ];
    return Container(
      padding: const EdgeInsets.fromLTRB(6, 0, 6, 8),
      decoration: BoxDecoration(
          border: Border(bottom: BorderSide(color: AppColors.borderCyan))),
      child: Row(children: children),
    );
  }
}

class _AppRow extends StatelessWidget {
  const _AppRow(this.r, this.p, {required this.compact});
  final AssureReport r;
  final Portfolio p;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final c = r.counts;
    final unconfirmed =
        p.verifyNext.where((v) => identical(v.report, r)).length;
    final topRc = r.rootCauses.isEmpty ? null : r.rootCauses.first;
    final counts = Wrap(spacing: 6, runSpacing: 6, children: [
      for (final s in ['critical', 'high', 'medium', 'low'])
        _Count(s, c[s] ?? 0),
      if (unconfirmed > 0)
        Pill('$unconfirmed TO VERIFY',
            color: AppColors.purple,
            tooltip:
                'Medium findings that would be Critical/High if proven. Confirm or fix these first.'),
    ]);
    final scoreBar = Tooltip(
      message: '${r.score}/100',
      child: ClipRRect(
        borderRadius: BorderRadius.circular(4),
        child: LinearProgressIndicator(
          value: r.score / 100,
          minHeight: 8,
          backgroundColor: AppColors.bgSurface,
          color: gradeColor(r.grade),
        ),
      ),
    );
    final name =
        Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Text(r.name,
          overflow: TextOverflow.ellipsis,
          style: const TextStyle(fontWeight: FontWeight.w700, fontSize: 15)),
      Text(
        [
          if (r.stack.isNotEmpty) r.stack.take(4).join(', '),
          if (r.assessedAt.length >= 10) r.assessedAt.substring(0, 10),
        ].join(' · '),
        overflow: TextOverflow.ellipsis,
        style: TextStyle(fontSize: 12, color: AppColors.textSecondary),
      ),
    ]);
    return InkWell(
      borderRadius: BorderRadius.circular(10),
      onTap: () => Navigator.of(context)
          .push(MaterialPageRoute(builder: (_) => ReportScreen(report: r))),
      child: Container(
        padding: const EdgeInsets.symmetric(vertical: 10, horizontal: 6),
        decoration: BoxDecoration(
            border: Border(bottom: BorderSide(color: AppColors.borderCyan))),
        child: compact
            ? Row(children: [
                GradeBadge(r.grade, size: 44),
                const SizedBox(width: 28),
                Expanded(
                  child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        name,
                        const SizedBox(height: 6),
                        Row(children: [
                          Expanded(child: scoreBar),
                          const SizedBox(width: 8),
                          Text('${r.score}',
                              style:
                                  const TextStyle(fontWeight: FontWeight.w700)),
                        ]),
                        const SizedBox(height: 6),
                        counts,
                      ]),
                ),
              ])
            : Row(children: [
                GradeBadge(r.grade, size: 44),
                const SizedBox(width: 28),
                Expanded(flex: 4, child: name),
                const SizedBox(width: 12),
                SizedBox(
                  width: 150,
                  child: Row(children: [
                    Expanded(child: scoreBar),
                    const SizedBox(width: 8),
                    SizedBox(
                      width: 26,
                      child: Text('${r.score}',
                          textAlign: TextAlign.right,
                          style: const TextStyle(fontWeight: FontWeight.w700)),
                    ),
                  ]),
                ),
                const SizedBox(width: 16),
                Expanded(flex: 4, child: counts),
                const SizedBox(width: 12),
                Expanded(
                  flex: 3,
                  child: Text(
                    topRc == null ? 'No root causes' : 'Top: ${topRc.title}',
                    maxLines: 2,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                        fontSize: 12.5, color: AppColors.textSecondary),
                  ),
                ),
                Icon(Icons.chevron_right, color: AppColors.textDisabled),
              ]),
      ),
    );
  }
}

class _Count extends StatelessWidget {
  const _Count(this.sev, this.n);
  final String sev;
  final int n;
  @override
  Widget build(BuildContext context) {
    final label = sev[0].toUpperCase();
    return Tooltip(
      message: '$n $sev',
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 2),
        decoration: BoxDecoration(
          color: n == 0
              ? Colors.transparent
              : severityColor(sev).withValues(alpha: 0.14),
          borderRadius: BorderRadius.circular(6),
          border: Border.all(
              color: n == 0
                  ? AppColors.borderCyan
                  : severityColor(sev).withValues(alpha: 0.6)),
        ),
        child: Text('$label $n',
            style: TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w700,
                color: n == 0 ? AppColors.textDisabled : AppColors.text)),
      ),
    );
  }
}

// ------------------------------------------------------------ Root causes

class _RootCauses extends StatelessWidget {
  const _RootCauses(this.p);
  final Portfolio p;

  @override
  Widget build(BuildContext context) {
    final rcs = p.rootCauses;
    if (rcs.isEmpty) return const SizedBox.shrink();
    final maxF = rcs.map((r) => r.findings).reduce((a, b) => a > b ? a : b);
    return SectionCard(
      title: 'Systemic root causes',
      trailing: isCompact(context)
          ? null
          : Text('Fix once, fix everywhere',
              style: TextStyle(fontSize: 12, color: AppColors.textSecondary)),
      child: Column(children: [
        Container(
          padding: const EdgeInsets.only(bottom: 6),
          decoration: BoxDecoration(
              border: Border(bottom: BorderSide(color: AppColors.borderCyan))),
          child: const Row(children: [
            Expanded(
                child: HelpLabel('ROOT CAUSE · FINDINGS (BAR)', 'rc_findings')),
            SizedBox(width: 8),
            HelpLabel('APPS', 'rc_apps'),
            SizedBox(width: 12),
            HelpLabel('WORST', 'worst'),
          ]),
        ),
        const SizedBox(height: 4),
        for (final rc in rcs)
          Tooltip(
            message:
                '${rc.findings} findings (${rc.proven} proven) in: ${rc.apps.join(", ")}'
                ' · ~${rc.effortDays.toStringAsFixed(1)} days to fix',
            child: Padding(
              padding: const EdgeInsets.symmetric(vertical: 7),
              child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(children: [
                      Expanded(
                        child: Text('${rc.id} · ${rc.title}',
                            overflow: TextOverflow.ellipsis,
                            style:
                                const TextStyle(fontWeight: FontWeight.w600)),
                      ),
                      const SizedBox(width: 8),
                      Text('${rc.apps.length} of ${p.apps} apps',
                          style: TextStyle(
                              fontSize: 12.5, color: AppColors.textSecondary)),
                      const SizedBox(width: 8),
                      SeverityPill(rc.worst),
                    ]),
                    const SizedBox(height: 5),
                    Row(children: [
                      Expanded(
                        child: LayoutBuilder(
                          builder: (context, box) => Align(
                            alignment: Alignment.centerLeft,
                            child: Container(
                              height: 10,
                              width: (box.maxWidth * rc.findings / maxF)
                                  .clamp(4, box.maxWidth),
                              decoration: BoxDecoration(
                                color: AppColors.cyan.withValues(alpha: 0.8),
                                borderRadius: BorderRadius.circular(4),
                              ),
                            ),
                          ),
                        ),
                      ),
                      const SizedBox(width: 8),
                      SizedBox(
                        width: 36,
                        child: Text('${rc.findings}',
                            textAlign: TextAlign.right,
                            style: const TextStyle(
                                fontWeight: FontWeight.w700, fontSize: 13)),
                      ),
                    ]),
                  ]),
            ),
          ),
      ]),
    );
  }
}

// ------------------------------------------------------------ Verify next

class _VerifyNext extends StatelessWidget {
  const _VerifyNext(this.p);
  final Portfolio p;

  @override
  Widget build(BuildContext context) {
    return SectionCard(
      title: 'Verify next: could be Critical/High, not yet proven',
      accent: AppColors.purple,
      child: Column(children: [
        for (final v in p.verifyNext)
          ListTile(
            contentPadding: const EdgeInsets.symmetric(horizontal: 4),
            dense: true,
            leading: SeverityPill(v.finding.severity,
                proposed: v.finding.proposedSeverity),
            title: Text(v.finding.title,
                style: const TextStyle(fontWeight: FontWeight.w600)),
            subtitle: Text('${v.report.name} · ${v.finding.location}',
                overflow: TextOverflow.ellipsis),
            trailing: ProofPill(v.finding.proof),
            onTap: () => openFinding(context, v.report, v.finding),
          ),
      ]),
    );
  }
}

// ------------------------------------------------------------ Gap matrix

class _GapMatrix extends StatelessWidget {
  const _GapMatrix(this.p);
  final Portfolio p;

  @override
  Widget build(BuildContext context) {
    final ids = p.gapIds;
    if (ids.isEmpty) return const SizedBox.shrink();
    final ok = AppColors.good;
    final miss = AppColors.error;
    Widget cell(bool? present) => Tooltip(
          message: present == null
              ? 'Not assessed'
              : present
                  ? 'Present'
                  : 'Missing',
          child: Icon(
            present == null
                ? Icons.remove
                : present
                    ? Icons.check_circle
                    : Icons.cancel,
            size: 18,
            color: present == null
                ? AppColors.textDisabled
                : present
                    ? ok
                    : miss,
          ),
        );
    return SectionCard(
      title: 'Governance controls by app',
      trailing: Wrap(
          spacing: 10,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            _Legend(Icons.check_circle, ok, 'present'),
            _Legend(Icons.cancel, miss, 'missing'),
            HelpIcon('control_cell', size: 14),
          ]),
      child: SingleChildScrollView(
        scrollDirection: Axis.horizontal,
        child: DataTable(
          headingRowHeight: 44,
          dataRowMinHeight: 36,
          dataRowMaxHeight: 44,
          columnSpacing: 18,
          horizontalMargin: 4,
          columns: [
            const DataColumn(label: HelpLabel('CONTROL', 'control')),
            for (final r in p.reports)
              DataColumn(
                label: SizedBox(
                  width: 84,
                  child: Text(r.name,
                      maxLines: 2,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(fontSize: 12)),
                ),
              ),
            const DataColumn(
                label: HelpLabel('MISSING', 'missing'), numeric: true),
          ],
          rows: [
            for (final (id, title) in ids)
              DataRow(cells: [
                DataCell(SizedBox(
                  width: 260,
                  child: Text('$id · $title',
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(fontSize: 13)),
                )),
                for (final r in p.reports)
                  DataCell(Center(child: cell(p.gapPresent(r, id)))),
                DataCell(Text(
                    '${p.reports.where((r) => p.gapPresent(r, id) == false).length}/${p.apps}',
                    style: const TextStyle(fontWeight: FontWeight.w700))),
              ]),
          ],
        ),
      ),
    );
  }
}

class _Legend extends StatelessWidget {
  const _Legend(this.icon, this.color, this.label);
  final IconData icon;
  final Color color;
  final String label;
  @override
  Widget build(BuildContext context) =>
      Row(mainAxisSize: MainAxisSize.min, children: [
        Icon(icon, size: 14, color: color),
        const SizedBox(width: 4),
        Text(label,
            style: TextStyle(fontSize: 12, color: AppColors.textSecondary)),
      ]);
}
