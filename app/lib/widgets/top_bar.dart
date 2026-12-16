import 'package:material_ui/material_ui.dart';

import '../config.dart';
import '../services/open.dart';
import '../services/report_loader.dart';
import '../theme/colors.dart';
import '../theme/responsive.dart';
import '../theme/theme_mode.dart';

const buildLabel =
    'build ${String.fromEnvironment('BUILD_NUM', defaultValue: 'dev')} '
    '(${String.fromEnvironment('BUILD_SHA', defaultValue: 'local')})';

/// Actions shared by every screen's top bar: Samples, light/dark, and a menu.
List<Widget> topBarActions(BuildContext context,
    {List<Widget> leading = const []}) {
  final cfg = CodeAssureScope.of(context);
  return [
    ...leading,
    if (cfg.showSamples)
      PopupMenuButton<String>(
        tooltip: 'Sample reports (fictional apps)',
        icon: isCompact(context) ? const Icon(Icons.science_outlined) : null,
        child: isCompact(context)
            ? null
            : const Padding(
                padding: EdgeInsets.symmetric(horizontal: 8),
                child: Row(mainAxisSize: MainAxisSize.min, children: [
                  Icon(Icons.science_outlined, size: 20),
                  SizedBox(width: 6),
                  Text('Samples'),
                  Icon(Icons.arrow_drop_down),
                ]),
              ),
        onSelected: (v) => switch (v) {
          'portfolio' => openPortfolio(context, demo: true),
          _ => openReport(context, () => ReportLoader.demo(v)),
        },
        itemBuilder: (_) => const [
          PopupMenuItem(
              enabled: false, child: Text('SAMPLES · FICTIONAL APPS')),
          PopupMenuItem(
              value: 'acmehr_initial',
              child: ListTile(
                  leading: Icon(Icons.description_outlined),
                  title: Text('Sample report'),
                  subtitle: Text('AcmeHR, grade F'))),
          PopupMenuItem(
              value: 'acmehr_retest',
              child: ListTile(
                  leading: Icon(Icons.published_with_changes),
                  title: Text('Sample re-test'),
                  subtitle: Text('AcmeHR four weeks later, F → B'))),
          PopupMenuItem(
              value: 'portfolio',
              child: ListTile(
                  leading: Icon(Icons.insights_outlined),
                  title: Text('Sample portfolio'),
                  subtitle: Text('Four apps side by side'))),
        ],
      ),
    ValueListenableBuilder<bool>(
      valueListenable: lightMode,
      builder: (context, light, _) => IconButton(
        tooltip: light ? 'Dark mode' : 'Light mode',
        icon:
            Icon(light ? Icons.dark_mode_outlined : Icons.light_mode_outlined),
        onPressed: () => lightMode.value = !light,
      ),
    ),
    PopupMenuButton<String>(
      tooltip: 'Menu',
      icon: const Icon(Icons.menu),
      onSelected: (v) {
        if (v == 'theme') lightMode.value = !lightMode.value;
        if (v == 'about') _about(context, cfg);
      },
      itemBuilder: (_) => [
        const PopupMenuItem(
            value: 'about',
            child: ListTile(
                leading: Icon(Icons.info_outline), title: Text('About'))),
        PopupMenuItem(
            value: 'theme',
            child: ListTile(
                leading: Icon(lightMode.value
                    ? Icons.dark_mode_outlined
                    : Icons.light_mode_outlined),
                title: Text(lightMode.value ? 'Dark mode' : 'Light mode'))),
      ],
    ),
    const SizedBox(width: 4),
  ];
}

void _about(BuildContext context, CodeAssureConfig cfg) => showAboutDialog(
      context: context,
      applicationName: cfg.productName,
      applicationVersion: buildLabel,
      applicationIcon:
          Icon(Icons.verified_user_outlined, color: AppColors.cyan, size: 36),
      applicationLegalese: cfg.publisher,
      children: [
        const SizedBox(height: 12),
        Text(cfg.tagline),
        const SizedBox(height: 8),
        const Text(
            'Reports you open are read in this browser and never uploaded. '
            'Only proven findings may be Critical or High.'),
      ],
    );

/// Title for a top bar: product name, then what is open.
class TopBarTitle extends StatelessWidget {
  const TopBarTitle({super.key, this.title, this.subtitle, this.leading});
  final String? title;
  final String? subtitle;
  final Widget? leading;

  @override
  Widget build(BuildContext context) {
    final cfg = CodeAssureScope.of(context);
    return Row(children: [
      if (leading != null) ...[leading!, const SizedBox(width: 10)],
      Expanded(
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text(title == null ? cfg.productName : '${cfg.productName} · $title',
              overflow: TextOverflow.ellipsis,
              style:
                  const TextStyle(fontWeight: FontWeight.w700, fontSize: 16)),
          if (subtitle != null)
            Text(subtitle!,
                overflow: TextOverflow.ellipsis,
                style: TextStyle(fontSize: 12, color: AppColors.textSecondary)),
        ]),
      ),
    ]);
  }
}
