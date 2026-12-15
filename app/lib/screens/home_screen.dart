import 'package:flutter/material.dart';
import '../theme/colors.dart';

import '../config.dart';
import '../models/portfolio.dart';
import '../models/report.dart';
import '../services/report_loader.dart';
import '../theme/responsive.dart';
import '../widgets/common.dart';
import 'portfolio_screen.dart';
import 'report_screen.dart';

class HomeScreen extends StatelessWidget {
  const HomeScreen({super.key});

  Future<void> _open(
      BuildContext context, Future<dynamic> Function() load) async {
    try {
      final report = await load();
      if (report == null || !context.mounted) return;
      Navigator.of(context).push(
          MaterialPageRoute(builder: (_) => ReportScreen(report: report)));
    } catch (e) {
      if (!context.mounted) return;
      ScaffoldMessenger.of(context)
          .showSnackBar(SnackBar(content: Text('Could not open report: $e')));
    }
  }

  Future<void> _openPortfolio(BuildContext context, {bool demo = false}) async {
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

  @override
  Widget build(BuildContext context) {
    final compact = isCompact(context);
    final t = Theme.of(context).textTheme;
    final cfg = CodeAssureScope.of(context);
    return Scaffold(
      body: SafeArea(
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 1080),
            child: ListView(
              padding: EdgeInsets.symmetric(
                  horizontal: compact ? 16 : 32, vertical: 24),
              children: [
                Row(children: [
                  const Icon(Icons.verified_user_outlined,
                      color: AppColors.cyan, size: 30),
                  const SizedBox(width: 10),
                  Flexible(
                    child: Text(cfg.productName,
                        overflow: TextOverflow.ellipsis,
                        style: t.titleLarge
                            ?.copyWith(fontWeight: FontWeight.w800)),
                  ),
                  if (cfg.badge.isNotEmpty) ...[
                    const SizedBox(width: 8),
                    Pill(cfg.badge, color: AppColors.purple),
                  ],
                ]),
                SizedBox(height: compact ? 24 : 40),
                Text(cfg.tagline,
                    style: (compact ? t.headlineMedium : t.displaySmall)
                        ?.copyWith(fontWeight: FontWeight.w800, height: 1.1)),
                const SizedBox(height: 12),
                Text(
                  'Pen-test and architecture review for software written by LLMs and coding agents. '
                  'Every finding is proven with evidence or labelled a hypothesis, grouped by root cause, '
                  'and reported for the CIO, the CTO, the architect and the coding agent that will fix it.',
                  style: t.titleMedium
                      ?.copyWith(color: AppColors.textSecondary, height: 1.45),
                ),
                const SizedBox(height: 28),
                Wrap(spacing: 14, runSpacing: 14, children: [
                  for (final a in cfg.extraHomeActions)
                    _ActionCard(
                        icon: a.icon,
                        title: a.title,
                        body: a.body,
                        onTap: () => a.onTap(context)),
                  if (cfg.showSamples)
                    _ActionCard(
                      icon: Icons.description_outlined,
                      title: 'Sample report',
                      body:
                          'AcmeHR Portal (fictional): a Lovable + Supabase app, grade F. '
                          'Executive brief, root causes, findings with agent fix prompts.',
                      onTap: () => _open(
                          context, () => ReportLoader.demo('acmehr_initial')),
                    ),
                  if (cfg.showSamples)
                    _ActionCard(
                      icon: Icons.published_with_changes,
                      title: 'Sample re-test',
                      body:
                          'The same app four weeks later: fixed, still open, new and regressed findings; grade F → B.',
                      onTap: () => _open(
                          context, () => ReportLoader.demo('acmehr_retest')),
                    ),
                  _ActionCard(
                    icon: Icons.folder_open,
                    title: 'Open a report file',
                    body:
                        'A .json report from the code-assure scanner. It is read in this browser '
                        'and never uploaded.',
                    onTap: () => _open(context, ReportLoader.pickFile),
                  ),
                  _ActionCard(
                    icon: Icons.dashboard_outlined,
                    title: 'Portfolio dashboard',
                    body:
                        'Select several .json reports (one per app) to compare grades, systemic root causes, '
                        'what to verify next and governance gaps. Read in this browser, never uploaded.',
                    onTap: () => _openPortfolio(context),
                  ),
                  if (cfg.showSamples)
                    _ActionCard(
                      icon: Icons.insights_outlined,
                      title: 'Sample portfolio',
                      body:
                          'Four fictional apps side by side, to see the dashboard before scanning your own.',
                      onTap: () => _openPortfolio(context, demo: true),
                    ),
                ]),
                const SizedBox(height: 36),
                Text('How an assessment works',
                    style: t.titleLarge?.copyWith(fontWeight: FontWeight.w700)),
                const SizedBox(height: 12),
                const _Pipeline(),
                const SizedBox(height: 28),
                const SectionCard(
                  title: 'The rule we never break',
                  accent: AppColors.purple,
                  child: Text(
                    'An analyzer or an AI agent may only propose a vulnerability. A finding is Critical or High '
                    'only when the deterministic verifier holds proof. Everything else is capped and labelled '
                    'LIKELY or HYPOTHESIS, so one false critical never costs you the board\'s trust.',
                    style: TextStyle(height: 1.5),
                  ),
                ),
                const SizedBox(height: 12),
                Text('Run it on your own repository',
                    style:
                        t.titleMedium?.copyWith(fontWeight: FontWeight.w700)),
                const SizedBox(height: 8),
                const CopyBlock(
                  'pip install "git+https://github.com/nivilabs/code-assure#subdirectory=scanner"\n'
                  'code-assure scan path/to/repo -o report.json --md report.md\n'
                  '# then: Open a report file → report.json\n'
                  '# several apps: code-assure portfolio *.json --md portfolio.md\n'
                  '#   or Portfolio dashboard → select all the .json files',
                ),
                const SizedBox(height: 32),
                Center(
                  child: Text(
                    '${cfg.publisher} · build ${const String.fromEnvironment('BUILD_NUM', defaultValue: 'dev')}'
                    ' (${const String.fromEnvironment('BUILD_SHA', defaultValue: 'local')})',
                    style: t.bodySmall?.copyWith(color: AppColors.textDisabled),
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

class _ActionCard extends StatelessWidget {
  const _ActionCard(
      {required this.icon,
      required this.title,
      required this.body,
      required this.onTap});
  final IconData icon;
  final String title;
  final String body;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final w = isCompact(context) ? double.infinity : 320.0;
    return SizedBox(
      width: w,
      child: Material(
        color: AppColors.bgElevated,
        borderRadius: BorderRadius.circular(16),
        child: InkWell(
          borderRadius: BorderRadius.circular(16),
          onTap: onTap,
          child: Container(
            padding: const EdgeInsets.all(18),
            decoration: BoxDecoration(
              borderRadius: BorderRadius.circular(16),
              border: Border.all(color: AppColors.borderCyan),
            ),
            child:
                Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              Icon(icon, color: AppColors.cyan, size: 28),
              const SizedBox(height: 10),
              Text(title,
                  style: const TextStyle(
                      fontSize: 17, fontWeight: FontWeight.w700)),
              const SizedBox(height: 6),
              Text(body,
                  style: const TextStyle(
                      color: AppColors.textSecondary, height: 1.4)),
            ]),
          ),
        ),
      ),
    );
  }
}

class _Pipeline extends StatelessWidget {
  const _Pipeline();

  static const steps = [
    (
      Icons.input,
      'Inputs',
      'Repo (read-only), live target with verified ownership, BaaS rules, test accounts, scope file.'
    ),
    (
      Icons.rule,
      'L1 Deterministic',
      'Secrets, supply chain, BaaS rules, fail-open handling, CI and agent permissions.'
    ),
    (
      Icons.psychology_outlined,
      'L2 Reasoning',
      'AI agents rebuild the architecture and propose business-logic attacks. Propose only.'
    ),
    (
      Icons.science_outlined,
      'L3 Dynamic proof',
      'Sandboxed probes: cross-tenant canaries, client bypass, webhook tamper.'
    ),
    (
      Icons.gavel,
      'Verifier',
      'Deterministic. The only component that can emit Critical/High.'
    ),
    (
      Icons.summarize_outlined,
      'Reports',
      'Executive · CTO · Architect · Findings + agent prompts · Compliance · Re-test.'
    ),
  ];

  @override
  Widget build(BuildContext context) {
    final compact = isCompact(context);
    final cards = [
      for (final (i, s) in steps.indexed)
        Container(
          width: compact ? double.infinity : 160,
          padding: const EdgeInsets.all(12),
          decoration: BoxDecoration(
            color: AppColors.bgSurface,
            borderRadius: BorderRadius.circular(12),
            border: Border.all(
                color: i == 4 ? AppColors.purple : AppColors.borderCyan),
          ),
          child:
              Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Row(children: [
              Icon(s.$1,
                  size: 20, color: i == 4 ? AppColors.purple : AppColors.cyan),
              const SizedBox(width: 6),
              Expanded(
                  child: Text(s.$2,
                      style: const TextStyle(fontWeight: FontWeight.w700))),
            ]),
            const SizedBox(height: 6),
            Text(s.$3,
                style: const TextStyle(
                    fontSize: 12.5,
                    color: AppColors.textSecondary,
                    height: 1.35)),
          ]),
        ),
    ];
    return Wrap(spacing: 10, runSpacing: 10, children: cards);
  }
}
