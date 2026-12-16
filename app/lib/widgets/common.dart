import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import '../models/report.dart';
import '../theme/colors.dart';

Color severityColor(String s) => switch (s) {
      'critical' => AppColors.error,
      'high' => AppColors.serious,
      'medium' => AppColors.warn,
      'low' => AppColors.info,
      _ => AppColors.neutral,
    };

Color gradeColor(String g) => switch (g) {
      'A' => AppColors.good,
      'B' => AppColors.goodSoft,
      'C' => AppColors.warn,
      'D' => AppColors.serious,
      _ => AppColors.error,
    };

class GradeBadge extends StatelessWidget {
  const GradeBadge(this.grade, {super.key, this.size = 72, this.score});
  final String grade;
  final double size;
  final int? score;

  @override
  Widget build(BuildContext context) {
    final c = gradeColor(grade);
    return Container(
      width: size,
      height: size,
      decoration: BoxDecoration(
        shape: BoxShape.circle,
        border: Border.all(color: c, width: size / 18),
        color: c.withValues(alpha: 0.12),
      ),
      alignment: Alignment.center,
      child: Column(mainAxisSize: MainAxisSize.min, children: [
        Text(grade,
            style: TextStyle(
                fontSize: size * 0.42,
                fontWeight: FontWeight.w800,
                color: c,
                height: 1)),
        if (score != null)
          Text('$score/100',
              style: TextStyle(
                  fontSize: size * 0.13, color: AppColors.textSecondary)),
      ]),
    );
  }
}

class Pill extends StatelessWidget {
  const Pill(this.text,
      {super.key, required this.color, this.filled = false, this.tooltip});
  final String text;
  final Color color;
  final bool filled;
  final String? tooltip;

  @override
  Widget build(BuildContext context) {
    final w = Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
      decoration: BoxDecoration(
        color: filled ? color : color.withValues(alpha: 0.12),
        borderRadius: BorderRadius.circular(999),
        border: Border.all(color: color.withValues(alpha: 0.6)),
      ),
      child: Text(text,
          style: TextStyle(
              fontSize: 11,
              fontWeight: FontWeight.w700,
              letterSpacing: 0.4,
              color: filled ? AppColors.onFilled : color)),
    );
    return tooltip == null ? w : Tooltip(message: tooltip!, child: w);
  }
}

class SeverityPill extends StatelessWidget {
  const SeverityPill(this.severity, {super.key, this.proposed});
  final String severity;
  final String? proposed;
  @override
  Widget build(BuildContext context) => Pill(
        severity.toUpperCase() +
            (proposed != null ? ' ↑${proposed!.toUpperCase()}' : ''),
        color: severityColor(severity),
        tooltip: proposed != null
            ? 'Proposed $proposed. Capped at $severity until proven: only PROVEN findings may be Critical/High.'
            : null,
      );
}

class ProofPill extends StatelessWidget {
  const ProofPill(this.proof, {super.key});
  final String proof;
  @override
  Widget build(BuildContext context) => Pill(
        proof.toUpperCase(),
        color: switch (proof) {
          'proven' => AppColors.good,
          'likely' => AppColors.purple,
          _ => AppColors.neutral,
        },
        filled: proof == 'proven',
        tooltip: switch (proof) {
          'proven' => 'Deterministic evidence or a verified reproducer.',
          'likely' =>
            'Strong static evidence; not yet confirmed by a live probe.',
          _ => 'A labelled hypothesis. Never Critical/High.',
        },
      );
}

class SectionCard extends StatelessWidget {
  const SectionCard(
      {super.key, required this.child, this.title, this.trailing, this.accent});
  final String? title;
  final Widget child;
  final Widget? trailing;
  final Color? accent;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 14),
      child: Material(
        color: AppColors.bgElevated,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(14),
          side: BorderSide(
              color: (accent ?? AppColors.cyan).withValues(alpha: 0.22)),
        ),
        child: Padding(
          padding: const EdgeInsets.all(16),
          child:
              Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            if (title != null)
              Padding(
                padding: const EdgeInsets.only(bottom: 10),
                child: Row(children: [
                  Expanded(
                    child: Text(title!,
                        style: Theme.of(context)
                            .textTheme
                            .titleMedium
                            ?.copyWith(fontWeight: FontWeight.w700)),
                  ),
                  if (trailing != null) trailing!,
                ]),
              ),
            child,
          ]),
        ),
      ),
    );
  }
}

class CopyBlock extends StatelessWidget {
  const CopyBlock(this.text, {super.key, this.label = 'Copy'});
  final String text;
  final String label;

  @override
  Widget build(BuildContext context) {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.fromLTRB(12, 8, 8, 12),
      decoration: BoxDecoration(
        color: AppColors.codeBg,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: AppColors.borderCyan),
      ),
      child: Column(crossAxisAlignment: CrossAxisAlignment.end, children: [
        TextButton.icon(
          onPressed: () {
            Clipboard.setData(ClipboardData(text: text));
            ScaffoldMessenger.of(context).showSnackBar(
                const SnackBar(content: Text('Copied to clipboard')));
          },
          icon: const Icon(Icons.copy, size: 16),
          label: Text(label),
        ),
        SizedBox(
          width: double.infinity,
          child: SelectableText(text,
              style: const TextStyle(
                  fontFamily: 'monospace', fontSize: 13, height: 1.45)),
        ),
      ]),
    );
  }
}

class Bullet extends StatelessWidget {
  const Bullet(this.text,
      {super.key, this.icon = Icons.chevron_right, this.color});
  final String text;
  final IconData icon;
  final Color? color;
  @override
  Widget build(BuildContext context) => Padding(
        padding: const EdgeInsets.only(bottom: 6),
        child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Icon(icon, size: 18, color: color ?? AppColors.cyan),
          const SizedBox(width: 6),
          Expanded(child: Text(text, style: const TextStyle(height: 1.4))),
        ]),
      );
}

IconData categoryIcon(String c) => switch (c) {
      'trust' => Icons.input,
      'access' => Icons.lock_outline,
      'secrets' => Icons.key_outlined,
      'supply_chain' => Icons.inventory_2_outlined,
      'pipeline' => Icons.rocket_launch_outlined,
      'ai_agents' => Icons.smart_toy_outlined,
      'business_logic' => Icons.payments_outlined,
      'resilience' => Icons.shield_outlined,
      'governance' => Icons.policy_outlined,
      _ => Icons.label_outline,
    };

class CategoryPill extends StatelessWidget {
  const CategoryPill(this.f, {super.key});
  final Finding f;
  @override
  Widget build(BuildContext context) => Pill(f.categoryLabel.toUpperCase(),
      color: AppColors.cyan, tooltip: categoryHelp[f.category]);
}

/// "Issue #12": the GitHub issue the ticketer filed for this finding.
class TicketPill extends StatelessWidget {
  const TicketPill(this.f, {super.key});
  final Finding f;
  @override
  Widget build(BuildContext context) {
    final t = f.ticket;
    if (t == null) return const SizedBox.shrink();
    return Pill('Issue #${t.$2}',
        color: AppColors.good, tooltip: 'Tracked in ${t.$1}#${t.$2}');
  }
}

/// Source lines around a finding, numbered, the flagged line highlighted.
class CodeContext extends StatelessWidget {
  const CodeContext(
      {super.key, required this.start, required this.lines, this.focus});
  final int start;
  final List<String> lines;
  final int? focus;

  @override
  Widget build(BuildContext context) {
    final width = '${start + lines.length}'.length;
    const mono =
        TextStyle(fontFamily: 'monospace', fontSize: 12.5, height: 1.5);
    return Container(
      width: double.infinity,
      decoration: BoxDecoration(
        color: AppColors.codeBg,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: AppColors.borderCyan),
      ),
      // Rows fill the box (so the highlight spans it) and scroll sideways when long.
      child: LayoutBuilder(
        builder: (context, box) => SingleChildScrollView(
          scrollDirection: Axis.horizontal,
          padding: const EdgeInsets.symmetric(vertical: 8),
          child: ConstrainedBox(
            constraints: BoxConstraints(minWidth: box.maxWidth),
            child: IntrinsicWidth(
              child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    for (final (i, l) in lines.indexed)
                      Container(
                        color: start + i == focus ? AppColors.highlight : null,
                        padding: const EdgeInsets.only(left: 8, right: 16),
                        child: Text.rich(TextSpan(children: [
                          TextSpan(
                              text: '${'${start + i}'.padLeft(width)}  ',
                              style:
                                  mono.copyWith(color: AppColors.textDisabled)),
                          TextSpan(
                              text: l.isEmpty ? ' ' : l,
                              style: mono.copyWith(
                                  fontWeight: start + i == focus
                                      ? FontWeight.w700
                                      : null)),
                        ])),
                      ),
                  ]),
            ),
          ),
        ),
      ),
    );
  }
}
