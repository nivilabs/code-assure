import 'package:material_ui/material_ui.dart';
import '../theme/colors.dart';

import '../config.dart';
import '../models/report.dart';
import '../theme/responsive.dart';
import '../widgets/common.dart';
import '../widgets/score_help.dart';
import '../widgets/top_bar.dart';
import 'finding_detail.dart';

/// One report, one tab per reader.
class ReportScreen extends StatelessWidget {
  const ReportScreen({super.key, required this.report});
  final AssureReport report;

  @override
  Widget build(BuildContext context) {
    final tabs = <(String, IconData, Widget)>[
      ('Executive', Icons.business_center_outlined, _Executive(report)),
      ('Root causes', Icons.account_tree_outlined, _RootCauses(report)),
      ('Findings', Icons.bug_report_outlined, _Findings(report)),
      if (report.architecture != null)
        ('Architecture', Icons.hub_outlined, _Architecture(report)),
      ('Governance', Icons.policy_outlined, _Governance(report)),
      ('Compliance', Icons.fact_check_outlined, _Compliance(report)),
      if (report.retest != null)
        ('Re-test', Icons.published_with_changes, _Retest(report)),
      for (final x in CodeAssureScope.of(context).extraReportTabs)
        if (x.build(context, report) case final Widget w) (x.label, x.icon, w),
    ];
    final compact = isCompact(context);
    return DefaultTabController(
      length: tabs.length,
      child: Scaffold(
        appBar: AppBar(
          titleSpacing: 0,
          title: TopBarTitle(
            leading: Tooltip(
                message:
                    'Security posture ${report.grade} (${report.score}/100)',
                child: GradeBadge(report.grade, size: 38)),
            title: report.name,
            subtitle: 'Security posture ${report.grade} · ${report.score}/100'
                ' · ${_date(report.assessedAt)}'
                '${report.commit != null ? " · ${report.commit}" : ""}',
          ),
          actions: topBarActions(context),
          bottom: TabBar(
            isScrollable: true,
            tabAlignment: TabAlignment.start,
            tabs: [
              for (final t in tabs)
                Tab(
                    icon: compact ? Icon(t.$2, size: 20) : null,
                    text: compact ? null : t.$1)
            ],
          ),
        ),
        body: TabBarView(children: [for (final t in tabs) _Page(child: t.$3)]),
      ),
    );
  }
}

String _date(String iso) => iso.length >= 10 ? iso.substring(0, 10) : iso;

class _Page extends StatelessWidget {
  const _Page({required this.child});
  final Widget child;
  @override
  Widget build(BuildContext context) => Align(
        alignment: Alignment.topCenter,
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 980),
          // Text on every tab can be selected and copied.
          child: SelectionArea(
            child: SingleChildScrollView(
              padding: EdgeInsets.all(isCompact(context) ? 12 : 24),
              child: child,
            ),
          ),
        ),
      );
}

// ------------------------------------------------------------ Executive

class _Executive extends StatelessWidget {
  const _Executive(this.r);
  final AssureReport r;

  @override
  Widget build(BuildContext context) {
    final c = r.counts;
    final p = r.pathToB;
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      SectionCard(
        accent: r.ship ? AppColors.good : AppColors.error,
        child: Wrap(
            spacing: 20,
            runSpacing: 16,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              Tooltip(
                message: 'How is this scored?',
                child: InkWell(
                  customBorder: const CircleBorder(),
                  onTap: () => showScoreHelp(context),
                  child: Column(mainAxisSize: MainAxisSize.min, children: [
                    Text('SECURITY POSTURE',
                        style: TextStyle(
                            fontSize: 11,
                            letterSpacing: 1.2,
                            fontWeight: FontWeight.w700,
                            color: AppColors.textSecondary)),
                    const SizedBox(height: 6),
                    GradeBadge(r.grade, size: 96, score: r.score),
                  ]),
                ),
              ),
              ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 680),
                child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Pill(r.ship ? 'CAN SHIP' : 'NOT READY',
                          color: r.ship ? AppColors.good : AppColors.error,
                          filled: true),
                      const SizedBox(height: 8),
                      Text(r.headline,
                          style: const TextStyle(
                              fontSize: 17,
                              fontWeight: FontWeight.w600,
                              height: 1.4)),
                      const SizedBox(height: 10),
                      Wrap(spacing: 6, runSpacing: 6, children: [
                        for (final s in severities.take(4))
                          Pill('${c[s]} ${s.toUpperCase()}',
                              color: severityColor(s)),
                      ]),
                    ]),
              ),
            ]),
      ),
      SectionCard(
        title: 'Top business risks',
        child: Column(children: [
          for (final (i, f) in r.topRisks.indexed)
            ListTile(
              contentPadding: EdgeInsets.zero,
              leading: CircleAvatar(
                radius: 14,
                backgroundColor:
                    severityColor(f.severity).withValues(alpha: 0.2),
                child: Text('${i + 1}',
                    style: TextStyle(
                        color: severityColor(f.severity), fontSize: 13)),
              ),
              title: Text(f.title,
                  style: const TextStyle(fontWeight: FontWeight.w600)),
              subtitle: Padding(
                padding: const EdgeInsets.only(top: 4),
                child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(f.impact,
                          style: TextStyle(color: AppColors.textSecondary)),
                      const SizedBox(height: 6),
                      Wrap(spacing: 6, runSpacing: 4, children: [
                        SeverityPill(f.severity, proposed: f.proposedSeverity),
                        ProofPill(f.proof),
                        Pill('~${_days(f.effortDays)} to fix',
                            color: AppColors.textSecondary),
                      ]),
                    ]),
              ),
              onTap: () => openFinding(context, r, f, list: r.topRisks),
            ),
        ]),
      ),
      if (r.decisions.isNotEmpty)
        SectionCard(
          title: 'Decisions needed from leadership',
          accent: AppColors.purple,
          child: Column(children: [
            for (final d in r.decisions)
              Bullet(d, icon: Icons.flag_outlined, color: AppColors.purple)
          ]),
        ),
      SectionCard(
        title: 'What drives the grade',
        trailing: TextButton.icon(
          onPressed: () => showScoreHelp(context),
          icon: const Icon(Icons.calculate_outlined, size: 16),
          label: const Text('How scores work'),
        ),
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          for (final d in r.gradeDrivers)
            Bullet(d, icon: Icons.trending_down, color: AppColors.serious),
          if (p.isNotEmpty) ...[
            const Divider(height: 24),
            Text(
                'Path to grade B: about ${p['effort_days']} engineer-days '
                '(${(p['finding_ids'] as List?)?.length ?? 0} fixes, listed on the roadmap).',
                style: const TextStyle(fontWeight: FontWeight.w600)),
          ],
        ]),
      ),
      if (r.subscores.isNotEmpty)
        SectionCard(
          title: 'Focus scores',
          trailing: const HelpIcon('subscore'),
          child: Column(children: [
            for (final sc in r.subscores) _SubScoreRow(r, sc),
          ]),
        ),
      if (r.strengths.isNotEmpty)
        SectionCard(
          title: "What's working well",
          accent: AppColors.good,
          child: Column(children: [
            for (final s in r.strengths)
              Bullet(s, icon: Icons.check_circle_outline, color: AppColors.good)
          ]),
        ),
    ]);
  }
}

String _days(double d) =>
    d < 1 ? '${(d * 8).round()}h' : '${d.toStringAsFixed(d % 1 == 0 ? 0 : 1)}d';

// ------------------------------------------------------------ Root causes (CTO)

class _RootCauses extends StatelessWidget {
  const _RootCauses(this.r);
  final AssureReport r;

  @override
  Widget build(BuildContext context) {
    final rm = r.roadmap;
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Padding(
        padding: EdgeInsets.only(bottom: 12),
        child: Text(
            'Causes over counts: each root cause is a design decision that explains a group of findings.',
            style: TextStyle(color: AppColors.textSecondary)),
      ),
      for (final rc in r.rootCauses)
        SectionCard(
          accent: severityColor(rc.worst),
          title: '${rc.id} · ${rc.title}',
          trailing: SeverityPill(rc.worst),
          child:
              Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Text(rc.explanation, style: const TextStyle(height: 1.45)),
            const SizedBox(height: 8),
            Text(
                '${rc.findingIds.length} finding(s) · ${rc.proven} proven · ~${_days(rc.effortDays)} effort'
                '${rc.relatedGaps.isNotEmpty ? " · related gaps: ${rc.relatedGaps.join(", ")}" : ""}',
                style: TextStyle(color: AppColors.textSecondary, fontSize: 13)),
            const SizedBox(height: 6),
            Wrap(spacing: 6, runSpacing: 6, children: [
              for (final id in rc.findingIds.take(12))
                ActionChip(
                  label: Text(r.finding(id)?.title ?? id,
                      overflow: TextOverflow.ellipsis),
                  avatar: Icon(Icons.circle,
                      size: 10,
                      color: severityColor(r.finding(id)?.severity ?? 'info')),
                  onPressed: () {
                    final f = r.finding(id);
                    if (f != null) {
                      openFinding(context, r, f, list: [
                        for (final x in rc.findingIds)
                          if (r.finding(x) case final Finding y) y
                      ]);
                    }
                  },
                ),
              if (rc.findingIds.length > 12)
                Chip(label: Text('+${rc.findingIds.length - 12} more')),
            ]),
          ]),
        ),
      SectionCard(
        title: '30 / 60 / 90-day remediation roadmap',
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          for (final k in ['30', '60', '90']) ...[
            Text('$k days',
                style: TextStyle(
                    fontWeight: FontWeight.w700, color: AppColors.cyan)),
            const SizedBox(height: 6),
            if (rm[k]!.isEmpty)
              const Bullet('Nothing scheduled.', icon: Icons.remove),
            for (final x in rm[k]!.take(15)) Bullet(x),
            if (rm[k]!.length > 15) Bullet('… and ${rm[k]!.length - 15} more'),
            const SizedBox(height: 10),
          ],
        ]),
      ),
    ]);
  }
}

// ------------------------------------------------------------ Findings (engineers / agents)

class _Findings extends StatefulWidget {
  const _Findings(this.r);
  final AssureReport r;
  @override
  State<_Findings> createState() => _FindingsState();
}

class _FindingsState extends State<_Findings> {
  final Set<String> _sev = {'critical', 'high', 'medium', 'low', 'info'};
  String _proof = 'all';
  String _cat = 'all';
  String _q = '';

  @override
  Widget build(BuildContext context) {
    final all = widget.r.findings;
    final shown = all
        .where((f) =>
            _sev.contains(f.severity) &&
            (_proof == 'all' || f.proof == _proof) &&
            (_cat == 'all' || f.category == _cat) &&
            (_q.isEmpty ||
                '${f.title} ${f.location} ${f.id} ${f.cls}'
                    .toLowerCase()
                    .contains(_q)))
        .toList();
    final byCat = <String, int>{};
    for (final f in all) {
      byCat[f.category] = (byCat[f.category] ?? 0) + 1;
    }
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      if (byCat.keys.any((k) => k.isNotEmpty)) ...[
        Wrap(spacing: 6, runSpacing: 6, children: [
          ChoiceChip(
            label: Text('All (${all.length})'),
            selected: _cat == 'all',
            onSelected: (_) => setState(() => _cat = 'all'),
          ),
          for (final e in categories.entries)
            if (byCat[e.key] case final int n)
              Tooltip(
                message: categoryHelp[e.key] ?? '',
                child: ChoiceChip(
                  avatar: Icon(categoryIcon(e.key), size: 16),
                  label: Text('${e.value} ($n)'),
                  selected: _cat == e.key,
                  onSelected: (_) => setState(() => _cat = e.key),
                ),
              ),
        ]),
        const SizedBox(height: 10),
      ],
      TextField(
        decoration: const InputDecoration(
            prefixIcon: Icon(Icons.search),
            hintText: 'Search title, file, id, class',
            isDense: true),
        onChanged: (v) => setState(() => _q = v.toLowerCase().trim()),
      ),
      const SizedBox(height: 10),
      Wrap(spacing: 6, runSpacing: 6, children: [
        for (final s in severities)
          FilterChip(
            label: Text(
                '${s[0].toUpperCase()}${s.substring(1)} (${widget.r.counts[s]})'),
            selected: _sev.contains(s),
            selectedColor: severityColor(s).withValues(alpha: 0.25),
            onSelected: (v) => setState(() => v ? _sev.add(s) : _sev.remove(s)),
          ),
        const SizedBox(width: 8),
        DropdownButton<String>(
          value: _proof,
          items: const [
            DropdownMenuItem(value: 'all', child: Text('Any proof')),
            DropdownMenuItem(value: 'proven', child: Text('Proven')),
            DropdownMenuItem(value: 'likely', child: Text('Likely')),
            DropdownMenuItem(value: 'hypothesis', child: Text('Hypothesis')),
          ],
          onChanged: (v) => setState(() => _proof = v ?? 'all'),
        ),
      ]),
      const SizedBox(height: 12),
      for (final f in shown)
        Card(
          color: AppColors.bgElevated,
          margin: const EdgeInsets.only(bottom: 8),
          shape: RoundedRectangleBorder(
              borderRadius: BorderRadius.circular(12),
              side: BorderSide(
                  color: severityColor(f.severity).withValues(alpha: 0.35))),
          child: ListTile(
            onTap: () => openFinding(context, widget.r, f, list: shown),
            title: Text(f.title,
                style: const TextStyle(fontWeight: FontWeight.w600)),
            subtitle: Padding(
              padding: const EdgeInsets.only(top: 6),
              child: Wrap(
                  spacing: 6,
                  runSpacing: 4,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    SeverityPill(f.severity, proposed: f.proposedSeverity),
                    ProofPill(f.proof),
                    if (f.category.isNotEmpty) CategoryPill(f),
                    if (f.ticket != null) TicketPill(f),
                    Text('${f.id} · ${f.location}',
                        style: TextStyle(
                            fontSize: 12, color: AppColors.textSecondary)),
                  ]),
            ),
            trailing: const Icon(Icons.chevron_right),
          ),
        ),
      if (shown.isEmpty)
        const Padding(
            padding: EdgeInsets.all(24), child: Text('No findings match.')),
    ]);
  }
}

// ------------------------------------------------------------ Architecture

class _Architecture extends StatelessWidget {
  const _Architecture(this.r);
  final AssureReport r;

  @override
  Widget build(BuildContext context) {
    final a = r.architecture!;
    final comps = (a['components'] as List? ?? []).cast<Map>();
    final flows = (a['flows'] as List? ?? []).cast<Map>();
    String name(Object? id) => comps
        .firstWhere((c) => c['id'] == id, orElse: () => {'name': id})['name']
        .toString();
    final zoneColor = {
      'internet': AppColors.error,
      'vendor': AppColors.purple,
      'third-party': AppColors.warn,
    };
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      SectionCard(
          title: 'Reconstructed architecture',
          child: Text('${a['summary'] ?? ''}',
              style: const TextStyle(height: 1.5))),
      SectionCard(
        title: 'Components and trust zones',
        child: Wrap(spacing: 10, runSpacing: 10, children: [
          for (final c in comps)
            Container(
              width: 210,
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: AppColors.bgSurface,
                borderRadius: BorderRadius.circular(10),
                border:
                    Border.all(color: zoneColor[c['zone']] ?? AppColors.cyan),
              ),
              child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text('${c['name']}',
                        style: const TextStyle(fontWeight: FontWeight.w700)),
                    const SizedBox(height: 4),
                    Pill('${c['zone']}'.toUpperCase(),
                        color: zoneColor[c['zone']] ?? AppColors.cyan),
                    const SizedBox(height: 6),
                    Text('Data: ${(c['data'] as List? ?? []).join(", ")}',
                        style: TextStyle(
                            fontSize: 12, color: AppColors.textSecondary)),
                  ]),
            ),
        ]),
      ),
      SectionCard(
        title: 'Data flows crossing a trust boundary',
        child: Column(children: [
          for (final f in flows)
            Bullet('${name(f['from'])} → ${name(f['to'])}: ${f['label']}',
                icon: f['boundary'] == true
                    ? Icons.shield_outlined
                    : Icons.arrow_forward,
                color:
                    f['boundary'] == true ? AppColors.serious : AppColors.cyan),
        ]),
      ),
      SectionCard(
        title: 'Target-state recommendations',
        accent: AppColors.good,
        child: Column(children: [
          for (final s in (a['target_state'] as List? ?? []))
            Bullet('$s', icon: Icons.check, color: AppColors.good),
        ]),
      ),
    ]);
  }
}

// ------------------------------------------------------------ Governance + coverage

class _Governance extends StatelessWidget {
  const _Governance(this.r);
  final AssureReport r;
  @override
  Widget build(BuildContext context) {
    final cov = r.coverage;
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      SectionCard(
        title: 'Process and governance gaps',
        child: Column(children: [
          for (final g in r.gaps)
            ListTile(
              contentPadding: EdgeInsets.zero,
              leading: Icon(
                  g['present'] == true
                      ? Icons.check_circle
                      : Icons.cancel_outlined,
                  color:
                      g['present'] == true ? AppColors.good : AppColors.error),
              title: Text('${g['id']} · ${g['title']}'),
              subtitle: Text(
                  '${g['evidence']}\nWhy it matters: ${g['why_it_matters']}',
                  style:
                      TextStyle(color: AppColors.textSecondary, height: 1.4)),
              isThreeLine: true,
            ),
        ]),
      ),
      SectionCard(
        title: 'Coverage and limits',
        accent: AppColors.purple,
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text('Layers run: ${(cov['layers_run'] as List? ?? []).join(", ")} · '
              'files scanned: ${cov['files_scanned'] ?? "?"}'
              '${cov['git_tracked_only'] == true ? " (git-tracked only)" : ""}'),
          if (cov['dependencies'] case final Map deps) ...[
            const SizedBox(height: 6),
            Text(_depsLine(deps)),
          ],
          const SizedBox(height: 8),
          const Text('Not covered by this assessment:',
              style: TextStyle(fontWeight: FontWeight.w600)),
          const SizedBox(height: 4),
          for (final x in (cov['not_covered'] as List? ?? []))
            Bullet('$x', icon: Icons.remove_circle_outline),
        ]),
      ),
    ]);
  }
}

// ------------------------------------------------------------ Compliance (GRC)

class _Compliance extends StatelessWidget {
  const _Compliance(this.r);
  final AssureReport r;
  @override
  Widget build(BuildContext context) {
    final byFw = <String, List<Map<String, dynamic>>>{};
    for (final c in r.compliance) {
      byFw.putIfAbsent('${c['framework']}', () => []).add(c);
    }
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Padding(
        padding: EdgeInsets.only(bottom: 12),
        child: Text(
            'Control mapping for GRC, auditors and insurers. "No findings" means none in what this assessment covered, '
            'not a pass of the control.',
            style: TextStyle(color: AppColors.textSecondary)),
      ),
      for (final e in byFw.entries)
        SectionCard(
          title: e.key,
          child: Column(children: [
            for (final c in e.value)
              ListTile(
                dense: true,
                contentPadding: EdgeInsets.zero,
                leading: Icon(
                    c['status'] == 'gap'
                        ? Icons.error_outline
                        : Icons.remove_done,
                    color: c['status'] == 'gap'
                        ? AppColors.serious
                        : AppColors.textDisabled),
                title: Text('${c['control']}'),
                trailing: Text(
                    c['status'] == 'gap'
                        ? '${(c['finding_ids'] as List).length} finding(s)'
                        : 'no findings',
                    style: TextStyle(color: AppColors.textSecondary)),
              ),
          ]),
        ),
    ]);
  }
}

// ------------------------------------------------------------ Re-test diff

class _Retest extends StatelessWidget {
  const _Retest(this.r);
  final AssureReport r;
  @override
  Widget build(BuildContext context) {
    final d = r.retest!;
    List<String> ids(String k) =>
        (d[k] as List? ?? []).map((e) => '$e').toList();
    final groups = [
      ('Fixed', ids('fixed'), AppColors.good, Icons.check_circle),
      ('Regressed', ids('regressed'), AppColors.error, Icons.trending_down),
      ('New', ids('new'), AppColors.serious, Icons.fiber_new),
      ('Still open', ids('still_open'), AppColors.warn, Icons.pending_outlined),
    ];
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      SectionCard(
        child: Row(children: [
          GradeBadge('${d['previous_grade']}', size: 64),
          const Padding(
              padding: EdgeInsets.symmetric(horizontal: 14),
              child: Icon(Icons.arrow_forward, size: 30)),
          GradeBadge('${d['grade']}', size: 64),
          const SizedBox(width: 18),
          Expanded(
            child: Text(
                'Re-test against the assessment of ${_date('${d['previous_assessed_at']}')}.',
                style: const TextStyle(fontSize: 16)),
          ),
        ]),
      ),
      for (final g in groups)
        SectionCard(
          title: '${g.$1} (${g.$2.length})',
          accent: g.$3,
          child: Column(children: [
            if (g.$2.isEmpty) const Bullet('None.', icon: Icons.remove),
            for (final id in g.$2)
              Bullet(
                  r.finding(id) != null
                      ? '$id · ${r.finding(id)!.title}'
                      : '$id (fixed: no longer present)',
                  icon: g.$4,
                  color: g.$3),
          ]),
        ),
    ]);
  }
}

class _SubScoreRow extends StatelessWidget {
  const _SubScoreRow(this.r, this.sc);
  final AssureReport r;
  final SubScore sc;

  @override
  Widget build(BuildContext context) {
    final fs = [
      for (final id in sc.findingIds)
        if (r.finding(id) case final Finding f) f
    ];
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 8),
      child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
        sc.applicable
            ? GradeBadge(sc.grade ?? '?', size: 44)
            : SizedBox(
                width: 44,
                child: Icon(Icons.remove_circle_outline,
                    color: AppColors.textDisabled)),
        const SizedBox(width: 14),
        Expanded(
          child:
              Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Text(
                sc.applicable
                    ? '${sc.title}  ·  ${sc.score}/100'
                    : '${sc.title}  ·  not applicable',
                style: const TextStyle(fontWeight: FontWeight.w700)),
            const SizedBox(height: 2),
            Text(sc.explanation,
                style: TextStyle(color: AppColors.textSecondary, height: 1.4)),
            if (sc.applicable && fs.isEmpty)
              Padding(
                padding: EdgeInsets.only(top: 4),
                child: Text('No findings in this area.',
                    style: TextStyle(color: AppColors.good)),
              ),
            for (final f in fs.take(5))
              InkWell(
                onTap: () => openFinding(context, r, f, list: fs.toList()),
                child: Padding(
                  padding: const EdgeInsets.only(top: 6),
                  child: Row(children: [
                    SeverityPill(f.severity, proposed: f.proposedSeverity),
                    const SizedBox(width: 8),
                    Expanded(
                        child: Text(f.title, overflow: TextOverflow.ellipsis)),
                  ]),
                ),
              ),
            if (fs.length > 5)
              Padding(
                padding: const EdgeInsets.only(top: 6),
                child: Text('+ ${fs.length - 5} more on the Findings tab',
                    style: TextStyle(color: AppColors.textSecondary)),
              ),
          ]),
        ),
      ]),
    );
  }
}

/// "Dependencies: 250 (Pub 170, PyPI 64, …) · vulnerabilities checked online / offline".
String _depsLine(Map deps) {
  final by = (deps['by_ecosystem'] as Map? ?? {}).entries.toList()
    ..sort((a, b) => (b.value as num).compareTo(a.value as num));
  final parts = by.map((e) => '${e.key} ${e.value}').join(', ');
  final scanned = (deps['source_scanned'] as List? ?? []).length;
  return 'Dependencies: ${deps['total'] ?? 0}${parts.isEmpty ? '' : ' ($parts)'} · '
      '${deps['online'] == true ? 'known vulnerabilities checked online (OSV.dev)'
          '${scanned > 0 ? ', $scanned source-scanned' : ''}' : 'offline: known vulnerabilities not checked'}';
}
