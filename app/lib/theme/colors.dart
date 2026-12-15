import 'package:flutter/material.dart';

/// Default palette (dark, cyan + purple). An embedding app can restyle the
/// whole UI through [CodeAssureConfig.theme]; these are the defaults the
/// screens use for surfaces, borders and secondary text.
class AppColors {
  AppColors._();
  static const Color cyan = Color(0xFF22D3EE);
  static const Color purple = Color(0xFF8B5CF6);
  static const Color bg = Color(0xFF060814);
  static const Color bgSurface = Color(0xFF0B0F1E);
  static const Color bgElevated = Color(0xFF11162A);
  static const Color borderCyan = Color(0x3322D3EE);
  static const Color textSecondary = Color(0xB3FFFFFF);
  static const Color textDisabled = Color(0x66FFFFFF);
  static const Color error = Color(0xFFEF4444);
}
