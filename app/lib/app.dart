import 'package:material_ui/material_ui.dart';
import 'package:google_fonts/google_fonts.dart';

import 'config.dart';
import 'screens/home_screen.dart';
import 'theme/colors.dart';
import 'theme/responsive.dart';
import 'theme/theme_mode.dart';

/// The whole report viewer as one widget. Run it directly (lib/main.dart),
/// or embed it in your own app with a [CodeAssureConfig].
class CodeAssureApp extends StatefulWidget {
  const CodeAssureApp({super.key, this.config = const CodeAssureConfig()});
  final CodeAssureConfig config;

  /// The default theme for the current [AppColors.light] setting.
  static ThemeData defaultTheme() {
    final light = AppColors.light;
    final brightness = light ? Brightness.light : Brightness.dark;
    final base = ThemeData(
      useMaterial3: true,
      brightness: brightness,
      scaffoldBackgroundColor: AppColors.bg,
      colorScheme: ColorScheme.fromSeed(
        seedColor: AppColors.cyan,
        brightness: brightness,
        primary: AppColors.cyan,
        secondary: AppColors.purple,
        surface: AppColors.bgSurface,
        onSurface: AppColors.text,
      ),
    );
    return base.copyWith(
      textTheme: GoogleFonts.interTextTheme(base.textTheme)
          .apply(bodyColor: AppColors.text, displayColor: AppColors.text),
      appBarTheme: AppBarTheme(
          backgroundColor: AppColors.bgSurface,
          foregroundColor: AppColors.text,
          surfaceTintColor: Colors.transparent,
          elevation: light ? 0.5 : 0,
          shadowColor: Colors.black26),
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: AppColors.bgElevated,
        border: OutlineInputBorder(borderRadius: BorderRadius.circular(10)),
      ),
    );
  }

  @override
  State<CodeAssureApp> createState() => _CodeAssureAppState();
}

class _CodeAssureAppState extends State<CodeAssureApp> {
  @override
  void initState() {
    super.initState();
    // Start in the reader's system setting; the top bar switches it.
    lightMode.value =
        WidgetsBinding.instance.platformDispatcher.platformBrightness ==
            Brightness.light;
    AppColors.light = lightMode.value;
    lightMode.addListener(_onTheme);
  }

  @override
  void dispose() {
    lightMode.removeListener(_onTheme);
    super.dispose();
  }

  void _onTheme() {
    setState(() => AppColors.light = lightMode.value);
    // Screens read AppColors directly, so repaint every element, not only
    // those that depend on Theme. Navigation and scroll state are kept.
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted) return;
      void rebuild(Element e) {
        e.markNeedsBuild();
        e.visitChildren(rebuild);
      }

      (context as Element).visitChildren(rebuild);
    });
  }

  @override
  Widget build(BuildContext context) {
    final config = widget.config;
    return CodeAssureScope(
      config: config,
      child: MaterialApp(
        title: config.productName,
        debugShowCheckedModeBanner: false,
        theme: config.theme ?? CodeAssureApp.defaultTheme(),
        builder: (context, child) => CodeAssureScope(
          config: config,
          child: responsiveTextScale(context, child),
        ),
        home: Builder(
          builder: (context) => config.shellBuilder == null
              ? const HomeScreen()
              : config.shellBuilder!(context, const HomeScreen()),
        ),
      ),
    );
  }
}
