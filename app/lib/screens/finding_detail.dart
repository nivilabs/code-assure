import 'package:flutter/material.dart';
import '../theme/colors.dart';

import '../models/report.dart';
import '../theme/responsive.dart';
import '../widgets/common.dart';

void openFinding(BuildContext context, AssureReport r, Finding f) {
  Navigator.of(context).push(
      MaterialPageRoute(builder: (_) => FindingDetail(report: r, finding: f)));
}

/// Finding detail for engineers and coding agents:
/// evidence, impact, fix, an agent fix prompt to paste, a regression test.
class FindingDetail extends StatelessWidget {
  const FindingDetail({super.key, required this.report, required this.finding});
  final AssureReport report;
  final Finding finding;

  @override
  Widget build(BuildContext context) {
    final f = finding;
    final rc = report.rootCauses.where((x) => x.id == f.rootCause).firstOrNull;
    return Scaffold(
      appBar: AppBar(title: Text(f.id)),
      body: Align(
        alignment: Alignment.topCenter,
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 900),
          child: ListView(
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
                      style: const TextStyle(color: AppColors.purple),
                    ),
                  ),
                const SizedBox(height: 16),
                SectionCard(
                    title: 'Location',
                    child:
                        SelectableText(f.location.isEmpty ? '—' : f.location)),
                SectionCard(
                    title: 'Evidence',
                    child: SelectableText(f.evidence,
                        style: const TextStyle(height: 1.45))),
                SectionCard(
                    title: 'Impact',
                    child:
                        Text(f.impact, style: const TextStyle(height: 1.45))),
                if (rc != null)
                  SectionCard(
                    title: 'Root cause · ${rc.id} ${rc.title}',
                    accent: AppColors.purple,
                    child: Text(rc.explanation,
                        style: const TextStyle(height: 1.45)),
                  ),
                SectionCard(
                    title: 'Fix',
                    accent: const Color(0xFF22C55E),
                    child: Text(f.fix, style: const TextStyle(height: 1.45))),
                SectionCard(
                  title: 'Agent fix prompt',
                  trailing: const Pill('Claude Code · Cursor · Lovable',
                      color: AppColors.cyan),
                  child: CopyBlock(f.agentPrompt, label: 'Copy prompt'),
                ),
                SectionCard(
                    title: 'Regression test',
                    child: CopyBlock(f.regressionTest)),
              ]),
        ),
      ),
    );
  }
}
