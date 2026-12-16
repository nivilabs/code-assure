import 'package:material_ui/material_ui.dart';
import '../theme/colors.dart';

import '../config.dart';
import '../services/report_loader.dart';
import '../theme/responsive.dart';
import '../services/open.dart';
import '../widgets/common.dart';
import '../widgets/top_bar.dart';

class HomeScreen extends StatelessWidget {
  const HomeScreen({super.key});

  @override
  Widget build(BuildContext context) {
    final compact = isCompact(context);
    final t = Theme.of(context).textTheme;
    final cfg = CodeAssureScope.of(context);
    // Text on this page can be selected and copied.
    return SelectionArea(
        child: Scaffold(
      appBar: AppBar(
        titleSpacing: 16,
        title: TopBarTitle(
            leading: Icon(Icons.verified_user_outlined,
                color: AppColors.cyan, size: 26)),
        actions: topBarActions(context, leading: [
          if (cfg.badge.isNotEmpty)
            Padding(
                padding: const EdgeInsets.only(right: 4),
                child: Center(child: Pill(cfg.badge, color: AppColors.purple))),
        ]),
      ),
      body: SafeArea(
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 1080),
            child: ListView(
              padding: EdgeInsets.symmetric(
                  horizontal: compact ? 16 : 32, vertical: 24),
              children: [
                SizedBox(height: compact ? 8 : 24),
                const _WhatThisIs(),
                SizedBox(height: compact ? 20 : 32),
                Text(cfg.tagline,
                    style: (compact ? t.headlineMedium : t.displaySmall)
                        ?.copyWith(fontWeight: FontWeight.w800, height: 1.1)),
                const SizedBox(height: 12),
                Text(
                  'Security and architecture review for software written by LLMs and coding agents. '
                  'Today the scanner reads your repository (it never runs or attacks anything); live, sandboxed '
                  'proof against a deployment you own is on the roadmap. Every finding is proven from the files or '
                  'labelled likely or hypothesis, grouped by root cause, and written for the CIO, the CTO, '
                  'the architect and the coding agent that will fix it.',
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
                  _ActionCard(
                    icon: Icons.folder_open,
                    title: 'Open a report',
                    body:
                        'One app, in depth: pick one .json report from the code-assure scanner. '
                        'Read in this browser, never uploaded.',
                    onTap: () => openReport(context, ReportLoader.pickFile),
                  ),
                  _ActionCard(
                    icon: Icons.dashboard_outlined,
                    title: 'Compare apps',
                    body:
                        'Several apps side by side: pick one .json report per app to compare grades, '
                        'shared root causes and what to fix first. Read in this browser, never uploaded.',
                    onTap: () => openPortfolio(context),
                  ),
                ]),
                const SizedBox(height: 36),
                Text('How an assessment works',
                    style: t.titleLarge?.copyWith(fontWeight: FontWeight.w700)),
                const SizedBox(height: 12),
                const _Pipeline(),
                const SizedBox(height: 28),
                SectionCard(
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
                Text('Scan your repository with code-assure',
                    style: t.titleLarge?.copyWith(fontWeight: FontWeight.w700)),
                const SizedBox(height: 6),
                Text(
                  'Free and open source (Apache-2.0). Runs on your machine, reads only the files in your '
                  'repository, and sends nothing anywhere unless you ask it to.',
                  style:
                      TextStyle(color: AppColors.textSecondary, height: 1.45),
                ),
                const SizedBox(height: 14),
                const _Step(
                  n: 1,
                  title: 'Install the scanner',
                  note: 'Python 3.10 or newer; nothing else to install.',
                  code:
                      'pip install "git+https://github.com/nivilabs/code-assure#subdirectory=scanner"',
                ),
                const _Step(
                  n: 2,
                  title: 'Scan',
                  note:
                      'Write reports outside the repository: a report maps your weaknesses, so never commit it.',
                  code:
                      'code-assure scan path/to/repo -o reports/my-app.json --md reports/my-app.md',
                ),
                const _Step(
                  n: 3,
                  title: 'Read the results',
                  note:
                      'Choose "Open a report" above and pick my-app.json. For several apps, run '
                      'code-assure portfolio reports/*.json --md portfolio.md, or use "Compare apps".',
                ),
                const _Step(
                  n: 4,
                  title: 'Or let your coding agent do it',
                  note:
                      'Claude Code plugin with skills to assess and to fix findings as reviewable pull requests:',
                  code:
                      '/plugin marketplace add nivilabs/code-assure\n/plugin install code-assure@nivilabs',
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
    ));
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
                  style:
                      TextStyle(color: AppColors.textSecondary, height: 1.4)),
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
      'L1 Static · today',
      'Reads the repo only: secrets, supply chain, BaaS rules, fail-open handling, CI, AI agents.'
    ),
    (
      Icons.psychology_outlined,
      'L2 Reasoning · planned',
      'AI agents rebuild the architecture and propose business-logic attacks. Propose only.'
    ),
    (
      Icons.science_outlined,
      'L3 Live proof · planned',
      'Sandboxed probes against a deployment you own: cross-tenant canaries, client bypass, webhook tamper.'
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
                style: TextStyle(
                    fontSize: 12.5,
                    color: AppColors.textSecondary,
                    height: 1.35)),
          ]),
        ),
    ];
    return Wrap(spacing: 10, runSpacing: 10, children: cards);
  }
}

class _Step extends StatelessWidget {
  const _Step(
      {required this.n, required this.title, required this.note, this.code});
  final int n;
  final String title;
  final String note;
  final String? code;

  @override
  Widget build(BuildContext context) => Padding(
        padding: const EdgeInsets.only(bottom: 14),
        child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
          CircleAvatar(
            radius: 13,
            backgroundColor: AppColors.cyan.withValues(alpha: 0.15),
            child: Text('$n',
                style: TextStyle(
                    fontSize: 13,
                    fontWeight: FontWeight.w700,
                    color: AppColors.cyan)),
          ),
          const SizedBox(width: 12),
          Expanded(
            child:
                Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              Text(title,
                  style: const TextStyle(
                      fontWeight: FontWeight.w700, fontSize: 15)),
              const SizedBox(height: 3),
              Text(note,
                  style:
                      TextStyle(color: AppColors.textSecondary, height: 1.4)),
              if (code != null) ...[
                const SizedBox(height: 8),
                CopyBlock(code!)
              ],
            ]),
          ),
        ]),
      );
}

/// Says plainly what this site does and what the scanner behind it does today.
class _WhatThisIs extends StatelessWidget {
  const _WhatThisIs();

  static const checks = [
    (
      Icons.key_outlined,
      'Secrets',
      'API keys, tokens and passwords committed to the repo'
    ),
    (
      Icons.lock_outline,
      'Access rules',
      'Supabase RLS, Firebase rules, CORS, client-only checks'
    ),
    (
      Icons.input,
      'Untrusted input',
      'SQL built from strings, raw HTML, shell injection in CI'
    ),
    (
      Icons.inventory_2_outlined,
      'Dependencies',
      'Look-alike names, install scripts, pinning, licences; known CVEs with --online'
    ),
    (
      Icons.rocket_launch_outlined,
      'CI/CD pipeline',
      'Workflow permissions, unpinned actions, curl | sh, deploy approvals'
    ),
    (
      Icons.smart_toy_outlined,
      'AI agents',
      'Tool privileges, human approval, sandboxing, MCP servers'
    ),
    (
      Icons.shield_outlined,
      'Resilience',
      'Swallowed errors, fail-open config, missing rate limits'
    ),
    (
      Icons.policy_outlined,
      'Governance',
      'CODEOWNERS, SBOM, security contact, secret rotation'
    ),
  ];

  @override
  Widget build(BuildContext context) {
    final cfg = CodeAssureScope.of(context);
    return SectionCard(
      accent: AppColors.cyan,
      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Text('What this site is',
            style: Theme.of(context)
                .textTheme
                .titleMedium
                ?.copyWith(fontWeight: FontWeight.w800)),
        const SizedBox(height: 6),
        Text(
          '${cfg.productName} is a report viewer. It does not scan anything: it opens the .json reports that the '
          'code-assure scanner produces on your own machine, and reads them in this browser without uploading them.',
          style: const TextStyle(height: 1.5),
        ),
        const SizedBox(height: 14),
        Text('What the code-assure scanner checks today',
            style: const TextStyle(fontWeight: FontWeight.w700)),
        const SizedBox(height: 8),
        Wrap(spacing: 10, runSpacing: 10, children: [
          for (final c in checks)
            SizedBox(
              width: isCompact(context) ? double.infinity : 240,
              child:
                  Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
                Icon(c.$1, size: 18, color: AppColors.cyan),
                const SizedBox(width: 8),
                Expanded(
                  child: Text.rich(TextSpan(children: [
                    TextSpan(
                        text: '${c.$2}\n',
                        style: const TextStyle(fontWeight: FontWeight.w700)),
                    TextSpan(
                        text: c.$3,
                        style: TextStyle(
                            fontSize: 12.5,
                            color: AppColors.textSecondary,
                            height: 1.35)),
                  ])),
                ),
              ]),
            ),
        ]),
        const SizedBox(height: 14),
        Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Icon(Icons.info_outline, size: 18, color: AppColors.purple),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              'It reads source files only. It never runs your code, never attacks a live site, and is not a '
              'penetration test. Findings it can\'t prove from the files are labelled LIKELY or HYPOTHESIS. '
              'Live, sandboxed proof against a deployment you own is planned.',
              style: TextStyle(color: AppColors.textSecondary, height: 1.45),
            ),
          ),
        ]),
      ]),
    );
  }
}
