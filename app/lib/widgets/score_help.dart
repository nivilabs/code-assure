import 'package:flutter/material.dart';
import '../theme/colors.dart';

import 'common.dart';

// Mirrors scanner/code_assure/grade.py. test/widget_test.dart reads grade.py
// and fails if these drift, so the help text can never lie about the maths.
const scorePenalty = {'critical': 30, 'high': 15, 'medium': 4, 'low': 1};
const scoreConfidence = {'proven': 1.0, 'likely': 0.6, 'hypothesis': 0.25};
const scoreLowCap = 8;
const scoreGapPenalty = 2;
const scoreBands = [(90, 'A'), (80, 'B'), (68, 'C'), (50, 'D'), (0, 'F')];

/// Definitions shown by the "?" icons. Keys are used by [HelpIcon].
const helpTopics = {
  'grade': (
    'Grade',
    'A letter from the score: A ≥ 90 · B ≥ 80 · C ≥ 68 · D ≥ 50 · F below 50. '
        'A PROVEN Critical caps the grade at D and a PROVEN High caps it at C, whatever the score. '
        'Unproven findings can never cap the grade.'
  ),
  'score': (
    'Score (0–100) and bar',
    'The number is the score: start at 100, subtract severity points × confidence for each finding '
        '(all Low findings together at most 8), and 2 for each missing governance control. '
        'The bar shows the same score out of 100, coloured by grade (green A, lime B, yellow C, orange D, red F). '
        'Tap "How scores work" for the table and a worked example.'
  ),
  'counts': (
    'Findings: C · H · M · L and "to verify"',
    'How many findings the app has at each severity, after the proof gate: C = Critical, H = High, M = Medium, '
        'L = Low. "C 0 H 0 M 5 L 74" means no Critical, no High, 5 Medium, 74 Low. Grey boxes are zero. '
        'Only PROVEN findings may be Critical or High. The purple "N TO VERIFY" badge counts Medium findings that '
        'would be Critical/High if proven: confirm or fix those first.'
  ),
  'verify': (
    'To verify',
    'Findings an analyzer proposed as Critical/High that are not yet proven. They are capped at Medium until '
        'a live probe (L3) or a person confirms them. Confirm or fix these first.'
  ),
  'rootcause': (
    'Top root cause',
    'Findings are grouped by the underlying architecture or process cause (e.g. "fail-open error handling"). '
        'Fixing one root cause usually closes many findings at once. This is the group costing the most points.'
  ),
  'app': (
    'App',
    'The application or repository assessed, its detected stack, and the date of the assessment. '
        'If several reports of the same app are opened, only the newest is shown. Tap a row for the full report.'
  ),
  'apps_assessed': (
    'Apps assessed',
    'How many apps are in this dashboard, and how many got each grade (e.g. 4×B · 3×C).'
  ),
  'proven_severe': (
    'Proven Critical / High',
    'Findings with proof (deterministic evidence or a reproduced exploit) at Critical or High severity. '
        'These are the only findings that block shipping. Zero means nothing proven blocks a release.'
  ),
  'medium_low': (
    'Medium / Low',
    'Open Medium and Low findings across all apps. Medium includes capped findings that are waiting for proof.'
  ),
  'rc_apps': (
    'Apps affected',
    'In how many of the apps this root cause appears. A cause found in most apps is a team habit or a missing '
        'shared component: fix it once (a library, a template, a CI check) rather than app by app.'
  ),
  'rc_findings': (
    'Root cause and findings bar',
    'Each row is one underlying cause (e.g. "fail-open error handling") shared by findings across the apps. '
        'The bar and the number under it are how many findings that cause produced across all apps, scaled to '
        'the largest. Hover a row for which apps, how many are proven, and the estimated fix effort.'
  ),
  'worst': (
    'Worst severity',
    'The most severe finding under this root cause, after the proof gate.'
  ),
  'control': (
    'Governance control',
    'Process and governance safeguards checked in every repo: G1 threat model, G2 SBOM, G2b AI provenance, '
        'G3 secrets manager, G4 human review gate (CODEOWNERS), G5 incident/security contact, A7 audit log of '
        'sensitive actions, A8 security behaviour covered by tests. Each missing control costs 2 points.'
  ),
  'control_cell': (
    'Present / missing',
    'Green tick: evidence of the control was found in the repo. Red cross: no evidence found. '
        'Dash: not assessed for that app.'
  ),
  'missing': (
    'Missing',
    'In how many apps the control is missing. 7/7 means no app has it: usually the cheapest portfolio-wide win.'
  ),
  'average': (
    'Average score',
    'Plain mean of the apps\' scores. It ignores the grade caps, so read it as a trend, not a grade.'
  ),
  'subscore': (
    'Focus scores',
    'The same formula as the main score, applied only to one area\'s findings (for example Pipeline: '
        'how hard it is to get malicious code to production through CI/CD). Governance gaps are not '
        'included. A focus score explains part of the grade; it is not added to it, because those '
        'findings already count in the main score. "Not applicable" means the area doesn\'t exist in '
        'this repository (e.g. no CI workflows).'
  ),
};

class HelpIcon extends StatelessWidget {
  const HelpIcon(this.topic, {super.key, this.size = 15});
  final String topic;
  final double size;

  @override
  Widget build(BuildContext context) {
    final t = helpTopics[topic]!;
    return Tooltip(
      message: '${t.$1}: ${t.$2}',
      preferBelow: true,
      child: InkResponse(
        radius: 14,
        onTap: () => showHelp(context, topic),
        child: Icon(Icons.help_outline,
            size: size, color: AppColors.textSecondary),
      ),
    );
  }
}

/// A column label with its "?" helper. One inline text run (no Flex), so it
/// works in unbounded contexts such as DataTable headers.
class HelpLabel extends StatelessWidget {
  const HelpLabel(this.text, this.topic,
      {super.key, this.align = MainAxisAlignment.start});
  final String text;
  final String topic;
  final MainAxisAlignment align;

  @override
  Widget build(BuildContext context) => Text.rich(
        TextSpan(text: text, children: [
          WidgetSpan(
            alignment: PlaceholderAlignment.middle,
            child: Padding(
              padding: const EdgeInsets.only(left: 4),
              child: HelpIcon(topic, size: 14),
            ),
          ),
        ]),
        maxLines: 2,
        overflow: TextOverflow.ellipsis,
        textAlign:
            align == MainAxisAlignment.end ? TextAlign.right : TextAlign.left,
        style: const TextStyle(
            fontSize: 12,
            fontWeight: FontWeight.w700,
            letterSpacing: 0.4,
            color: AppColors.textSecondary),
      );
}

void showHelp(BuildContext context, String topic) {
  final t = helpTopics[topic]!;
  showDialog<void>(
    context: context,
    builder: (ctx) => AlertDialog(
      backgroundColor: AppColors.bgElevated,
      title: Text(t.$1),
      content: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 460),
        child: Text(t.$2, style: const TextStyle(height: 1.5)),
      ),
      actions: [
        TextButton(
            onPressed: () {
              Navigator.pop(ctx);
              showScoreHelp(context);
            },
            child: const Text('How scores work')),
        TextButton(
            onPressed: () => Navigator.pop(ctx), child: const Text('Close')),
      ],
    ),
  );
}

/// The full explanation: formula, points table, bands, caps, worked example.
void showScoreHelp(BuildContext context) {
  showDialog<void>(
    context: context,
    builder: (ctx) => Dialog(
      backgroundColor: AppColors.bgElevated,
      insetPadding: const EdgeInsets.all(16),
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 640, maxHeight: 760),
        child: Column(mainAxisSize: MainAxisSize.min, children: [
          Padding(
            padding: const EdgeInsets.fromLTRB(20, 16, 8, 0),
            child: Row(children: [
              const Expanded(
                child: Text('How scores work',
                    style:
                        TextStyle(fontSize: 20, fontWeight: FontWeight.w800)),
              ),
              IconButton(
                  onPressed: () => Navigator.pop(ctx),
                  icon: const Icon(Icons.close)),
            ]),
          ),
          const Flexible(
              child: SingleChildScrollView(
                  padding: EdgeInsets.fromLTRB(20, 8, 20, 20),
                  child: ScoreExplainer())),
        ]),
      ),
    ),
  );
}

class ScoreExplainer extends StatelessWidget {
  const ScoreExplainer({super.key});

  static const _h = TextStyle(fontSize: 15, fontWeight: FontWeight.w700);
  static const _p = TextStyle(height: 1.5, color: AppColors.textSecondary);

  @override
  Widget build(BuildContext context) {
    String pts(num v) => v == v.roundToDouble()
        ? '${v.toInt()}'
        : v.toStringAsFixed(2).replaceAll(RegExp(r'0$'), '');
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      const Text(
        'Every app starts at 100 and loses points for what the assessment finds. The score is a pure function '
        'of the findings, so the same code always gets the same score, and the report lists exactly where the '
        'points went ("What drives the grade").',
        style: _p,
      ),
      const SizedBox(height: 14),
      const Text('1 · Each finding costs severity × confidence', style: _h),
      const SizedBox(height: 8),
      Table(
        border: const TableBorder(
            horizontalInside: BorderSide(color: AppColors.borderCyan)),
        columnWidths: const {0: FlexColumnWidth(1.3)},
        children: [
          TableRow(children: [
            const _Cell('Severity', head: true),
            for (final e in scoreConfidence.entries)
              _Cell(
                  '${e.key[0].toUpperCase()}${e.key.substring(1)} ×${pts(e.value)}',
                  head: true,
                  right: true),
          ]),
          for (final s in scorePenalty.entries)
            TableRow(children: [
              Padding(
                padding: const EdgeInsets.symmetric(vertical: 6),
                child: Align(
                    alignment: Alignment.centerLeft,
                    child: SeverityPill(s.key)),
              ),
              for (final c in scoreConfidence.values)
                _Cell(pts(s.value * c), right: true),
            ]),
        ],
      ),
      const SizedBox(height: 6),
      const Text(
        'Proven = deterministic evidence or a reproduced exploit. Likely = strong evidence, not yet confirmed live. '
        'Hypothesis = a labelled guess. A guess costs a quarter of a proven issue.',
        style: TextStyle(
            fontSize: 12.5, height: 1.4, color: AppColors.textDisabled),
      ),
      const SizedBox(height: 14),
      const Text('2 · Two limits', style: _h),
      const SizedBox(height: 6),
      const Bullet(
          'All Low findings together cost at most $scoreLowCap points, so seventy hygiene items never '
          'outweigh one real hole.'),
      const Bullet(
          'Each missing governance control costs $scoreGapPenalty points: threat model, SBOM, AI provenance, '
          'secrets manager, CODEOWNERS review gate, security contact, audit log, security tests.'),
      const SizedBox(height: 10),
      const Text('3 · Grade from the score', style: _h),
      const SizedBox(height: 8),
      Wrap(spacing: 8, runSpacing: 8, children: [
        for (final (i, (floor, letter)) in scoreBands.indexed)
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
            decoration: BoxDecoration(
              borderRadius: BorderRadius.circular(8),
              border:
                  Border.all(color: gradeColor(letter).withValues(alpha: 0.6)),
              color: gradeColor(letter).withValues(alpha: 0.1),
            ),
            child: Text(
                '$letter  ${i == 0 ? '≥ $floor' : floor == 0 ? '< ${scoreBands[i - 1].$1}' : '$floor–${scoreBands[i - 1].$1 - 1}'}',
                style: const TextStyle(fontWeight: FontWeight.w700)),
          ),
      ]),
      const SizedBox(height: 8),
      const Bullet(
          'Caps: a PROVEN Critical caps the grade at D and a PROVEN High caps it at C, whatever the score. '
          'Only proven findings can cap a grade.',
          icon: Icons.gavel,
          color: AppColors.purple),
      const SizedBox(height: 10),
      const Text('4 · Worked example', style: _h),
      const SizedBox(height: 6),
      const CopyBlock(
        '100\n'
        ' − 15.4  five Medium: three proven (4 each), one likely (2.4), one hypothesis (1)\n'
        ' −  8    seventy-four Low, capped at 8\n'
        ' −  6    three missing controls (SBOM, CODEOWNERS, security contact) × 2\n'
        ' = 70.6 → 71 → C',
        label: 'Copy',
      ),
      const SizedBox(height: 8),
      const Text(
        'A repo with no findings at all can still score 84 (B) if eight governance controls are missing: '
        'the score measures process as well as code.',
        style: _p,
      ),
      const SizedBox(height: 10),
      const Text(
        'Weights are v0 and will be calibrated with real-world reports.',
        style: TextStyle(fontSize: 12, color: AppColors.textDisabled),
      ),
    ]);
  }
}

class _Cell extends StatelessWidget {
  const _Cell(this.text, {this.head = false, this.right = false});
  final String text;
  final bool head;
  final bool right;
  @override
  Widget build(BuildContext context) => Padding(
        padding: const EdgeInsets.symmetric(vertical: 8, horizontal: 4),
        child: Text(text,
            textAlign: right ? TextAlign.right : TextAlign.left,
            style: TextStyle(
                fontSize: 13,
                fontWeight: head ? FontWeight.w700 : FontWeight.w500,
                color: head ? AppColors.textSecondary : Colors.white)),
      );
}
