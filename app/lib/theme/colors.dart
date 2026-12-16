import 'package:material_ui/material_ui.dart';

/// Default palette, dark and light. [CodeAssureApp] sets [light] when the
/// reader picks a theme and rebuilds; an embedding app can restyle everything
/// through [CodeAssureConfig.theme].
///
/// Status colours (good / warn / error …) have a darker light-mode step so
/// text and pill outlines keep their contrast on a white surface.
class AppColors {
  AppColors._();

  static bool light = false;

  static Color _p(int dark, int lightValue) => Color(light ? lightValue : dark);

  static Color get cyan => _p(0xFF22D3EE, 0xFF0E7490);
  static Color get purple => _p(0xFF8B5CF6, 0xFF6D28D9);
  static Color get bg => _p(0xFF060814, 0xFFF6F7FB);
  static Color get bgSurface => _p(0xFF0B0F1E, 0xFFFFFFFF);
  static Color get bgElevated => _p(0xFF11162A, 0xFFFFFFFF);
  static Color get borderCyan => _p(0x3322D3EE, 0x330E7490);
  static Color get text => _p(0xFFFFFFFF, 0xFF0F172A);
  static Color get textSecondary => _p(0xB3FFFFFF, 0xFF475569);
  static Color get textDisabled => _p(0x66FFFFFF, 0xFF94A3B8);
  static Color get codeBg => _p(0x59000000, 0xFFF1F5F9);
  static Color get highlight => _p(0x40F97316, 0x33F97316);

  // status
  static Color get good => _p(0xFF22C55E, 0xFF15803D);
  static Color get goodSoft => _p(0xFF84CC16, 0xFF4D7C0F);
  static Color get warn => _p(0xFFEAB308, 0xFFA16207);
  static Color get serious => _p(0xFFF97316, 0xFFC2410C);
  static Color get error => _p(0xFFEF4444, 0xFFB91C1C);
  static Color get info => _p(0xFF38BDF8, 0xFF0369A1);
  static Color get neutral => _p(0xFF94A3B8, 0xFF64748B);

  /// Text on a filled status pill.
  static Color get onFilled => light ? Colors.white : Colors.black;
}
