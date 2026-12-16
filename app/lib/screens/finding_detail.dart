import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';

import '../models/report.dart';
import '../theme/colors.dart';
import '../theme/responsive.dart';
import '../widgets/common.dart';
import '../widgets/top_bar.dart';

/// Opens [f]. Prev/next walk [list] (what the reader was looking at,
/// e.g. the filtered findings), or every finding in the report.
void openFinding(BuildContext context, AssureReport r, Finding f,
    {List<Finding>? list}) {
  final items = list ?? r.findings;
  final i = items.indexWhere((x) => x.id == f.id);
  Navigator.of(context).push(MaterialPageRoute(
      builder: (_) => FindingDetail(
          report: r, items: i < 0 ? [f] : items, index: i < 0 ? 0 : i)));
}

/// Finding detail for engineers and coding agents: the code in context,
/// evidence, impact, fix, an agent fix prompt to paste, a regression test.
class FindingDetail extends StatefulWidget {
  const FindingDetail(
      {super.key, required this.report, required this.items, this.index = 0});
  final AssureReport report;
  final List<Finding> items;
  final int index;

  @override
  State<FindingDetail> createState() => _FindingDetailState();
}

class _FindingDetailState extends State<FindingDetail> {
  late int _i = widget.index;
  final _scroll = ScrollController();

  void _go(int delta) {
    final n = _i + delta;
    if (n < 0 || n >= widget.items.length) return;
    setState(() => _i = n);
    if (_scroll.hasClients) _scroll.jumpTo(0);
  }

  @override
  void dispose() {
    _scroll.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final f = widget.items[_i];
    final total = widget.items.length;
    final rc =
        widget.report.rootCauses.where((x) => x.id == f.rootCause).firstOrNull;
    final ctx = f.context;
    final nav = total > 1;
    return CallbackShortcuts(
      bindings: {
        const SingleActivator(LogicalKeyboardKey.arrowLeft): () => _go(-1),
        const SingleActivator(LogicalKeyboardKey.arrowRight): () => _go(1),
      },
      child: Focus(
        autofocus: true,
        child: Scaffold(
          appBar: AppBar(
            titleSpacing: 0,
            title: TopBarTitle(
                title: widget.report.name,
                subtitle: nav ? 'Finding ${_i + 1} of $total · ${f.id}' : f.id),
            actions: topBarActions(context, leading: [
              if (nav) ...[
                IconButton(
                    tooltip: 'Previous finding (←)',
                    onPressed: _i > 0 ? () => _go(-1) : null,
                    icon: const Icon(Icons.chevron_left)),
                IconButton(
                    tooltip: 'Next finding (→)',
                    onPressed: _i < total - 1 ? () => _go(1) : null,
                    icon: const Icon(Icons.chevron_right)),
              ],
            ]),
          ),
          bottomNavigationBar: nav ? _bottomNav(total) : null,
          body: Align(
            alignment: Alignment.topCenter,
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 900),
              child: SelectionArea(
                child: ListView(
                    key: ValueKey(f.id),
                    controller: _scroll,
                    padding: EdgeInsets.all(isCompact(context) ? 12 : 24),
                    children: [
                      Text(f.title,
                          style: Theme.of(context)
                              .textTheme
                              .headlineSmall
                              ?.copyWith(fontWeight: FontWeight.w700)),
                      const SizedBox(height: 10),
                      Wrap(spacing: 6, runSpacing: 6, children: [
                        SeverityPill(f.severity, proposed: f.proposedSeverity),
                        ProofPill(f.proof),
                        if (f.category.isNotEmpty) CategoryPill(f),
                        if (f.ticket != null) TicketPill(f),
                        Pill('Class ${f.cls}', color: AppColors.cyan),
                        if (f.cwe != null)
                          Pill(f.cwe!, color: AppColors.textSecondary),
                        if (f.owasp != null)
                          Pill(f.owasp!, color: AppColors.textSecondary),
                        Pill('Effort ~${f.effortDays}d',
                            color: AppColors.textSecondary),
                      ]),
                      if (f.proposedSeverity != null)
                        Padding(
                          padding: const EdgeInsets.only(top: 10),
                          child: Text(
                            'Proposed ${f.proposedSeverity}; shown as ${f.severity} until a reproducer proves it. '
                            'Only proven findings may be Critical or High.',
                            style: TextStyle(color: AppColors.purple),
                          ),
                        ),
                      const SizedBox(height: 16),
                      if (f.ticket case (final repo, final n, final url))
                        SectionCard(
                          title: 'Tracked in',
                          child: Text(
                              '$repo#$n${url.isEmpty ? '' : '  ·  $url'}\n'
                              'Audit reference: ${f.id} → issue #$n',
                              style: const TextStyle(height: 1.45)),
                        ),
                      SectionCard(
                        title: 'Location',
                        child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Text(f.location.isEmpty ? '—' : f.location),
                              if (ctx != null) ...[
                                const SizedBox(height: 10),
                                CodeContext(
                                    start: ctx.$1,
                                    lines: ctx.$2,
                                    focus: f.line),
                              ],
                            ]),
                      ),
                      SectionCard(
                          title: 'Evidence',
                          child: Text(f.evidence,
                              style: const TextStyle(height: 1.45))),
                      SectionCard(
                          title: 'Impact',
                          child: Text(f.impact,
                              style: const TextStyle(height: 1.45))),
                      if (rc != null)
                        SectionCard(
                          title: 'Root cause · ${rc.id} ${rc.title}',
                          accent: AppColors.purple,
                          child: Text(rc.explanation,
                              style: const TextStyle(height: 1.45)),
                        ),
                      SectionCard(
                          title: 'Fix',
                          accent: AppColors.good,
                          child: Text(f.fix,
                              style: const TextStyle(height: 1.45))),
                      SectionCard(
                        title: 'Agent fix prompt',
                        trailing: Pill('Claude Code · Cursor · Lovable',
                            color: AppColors.cyan),
                        child: CopyBlock(f.agentPrompt, label: 'Copy prompt'),
                      ),
                      SectionCard(
                          title: 'Regression test',
                          child: CopyBlock(f.regressionTest)),
                    ]),
              ),
            ),
          ),
        ),
      ),
    );
  }

  Widget _bottomNav(int total) {
    final prev = _i > 0 ? widget.items[_i - 1] : null;
    final next = _i < total - 1 ? widget.items[_i + 1] : null;
    Widget side(Finding? f, bool isNext) => Expanded(
          child: f == null
              ? const SizedBox()
              : TextButton(
                  onPressed: () => _go(isNext ? 1 : -1),
                  child: Row(
                      mainAxisAlignment: isNext
                          ? MainAxisAlignment.end
                          : MainAxisAlignment.start,
                      children: [
                        if (!isNext) const Icon(Icons.chevron_left),
                        Flexible(
                          child: Text(f.title,
                              overflow: TextOverflow.ellipsis,
                              textAlign:
                                  isNext ? TextAlign.end : TextAlign.start),
                        ),
                        if (isNext) const Icon(Icons.chevron_right),
                      ]),
                ),
        );
    return SafeArea(
      child: Material(
        color: AppColors.bgSurface,
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
          child: Row(children: [
            side(prev, false),
            Padding(
              padding: const EdgeInsets.symmetric(horizontal: 12),
              child: Text('${_i + 1} / $total',
                  style: TextStyle(color: AppColors.textSecondary)),
            ),
            side(next, true),
          ]),
        ),
      ),
    );
  }
}
