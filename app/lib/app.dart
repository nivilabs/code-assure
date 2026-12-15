import 'package:flutter/material.dart';
import 'package:google_fonts/google_fonts.dart';

import 'config.dart';
import 'screens/home_screen.dart';
import 'theme/colors.dart';
import 'theme/responsive.dart';

/// The whole report viewer as one widget. Run it directly (lib/main.dart),
/// or embed it in your own app with a [CodeAssureConfig].
class CodeAssureApp extends StatelessWidget {
  const CodeAssureApp({super.key, this.config = const CodeAssureConfig()});
  final CodeAssureConfig config;

  static ThemeData defaultTheme() {
    final base = ThemeData(
      useMaterial3: true,
      brightness: Brightness.dark,
      scaffoldBackgroundColor: AppColors.bg,
      colorScheme: ColorScheme.fromSeed(
        seedColor: AppColors.cyan,
        brightness: Brightness.dark,
        primary: AppColors.cyan,
        secondary: AppColors.purple,
        surface: AppColors.bgSurface,
      ),
    );
    return base.copyWith(
      textTheme: GoogleFonts.interTextTheme(base.textTheme),
      appBarTheme: const AppBarTheme(
          backgroundColor: AppColors.bgSurface,
          surfaceTintColor: Colors.transparent),
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: AppColors.bgElevated,
        border: OutlineInputBorder(borderRadius: BorderRadius.circular(10)),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    return CodeAssureScope(
      config: config,
      child: MaterialApp(
        title: config.productName,
        debugShowCheckedModeBanner: false,
        theme: config.theme ?? defaultTheme(),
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
