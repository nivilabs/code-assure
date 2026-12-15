// theme/responsive.dart — one breakpoint and one text-scale rule for the
// whole app, with a 720 px mobile/desktop split.
//
//  * width < 720  → compact layout (phones, narrow windows): tighter
//    padding, stacked rows, icon-only tabs.
//  * text scales smoothly with window width, from 1.0 at ≥1200 px down
//    to a floor of 0.88 at phone width, so text never gets tiny. It
//    multiplies the phone's own accessibility text size and the reader's
//    A−/A+ setting; it doesn't replace them.

import 'package:flutter/widgets.dart';

const double kCompactWidth = 720;

/// Below this height (a phone turned landscape: ~390 px) the desktop
/// controls don't fit either, so short screens use the phone layout too.
const double kCompactHeight = 500;

bool isCompact(BuildContext context) {
  final size = MediaQuery.sizeOf(context);
  return size.width < kCompactWidth || size.height < kCompactHeight;
}

/// For fixed-height pages (controls on top, bar pinned below, middle
/// Expanded): on a screen shorter than [minHeight] the page keeps
/// [minHeight] and the whole page scrolls, instead of the middle
/// collapsing to nothing (landscape phones).
class MinHeightScroll extends StatelessWidget {
  const MinHeightScroll(
      {super.key, required this.minHeight, required this.child});

  final double minHeight;
  final Widget child;

  @override
  Widget build(BuildContext context) => LayoutBuilder(
        builder: (context, c) => c.maxHeight >= minHeight
            ? child
            : SingleChildScrollView(
                child: SizedBox(height: minHeight, child: child)),
      );
}

double widthTextScale(double width) {
  const minW = 380.0, maxW = 1200.0, floor = 0.88;
  final t = ((width - minW) / (maxW - minW)).clamp(0.0, 1.0);
  return floor + (1 - floor) * t;
}

/// Wrap the app (MaterialApp.builder) so every Text scales with the window.
Widget responsiveTextScale(BuildContext context, Widget? child) {
  final mq = MediaQuery.of(context);
  final user = mq.textScaler.scale(1); // phone accessibility setting
  return MediaQuery(
    data: mq.copyWith(
        textScaler: TextScaler.linear(user * widthTextScale(mq.size.width))),
    child: child ?? const SizedBox.shrink(),
  );
}

/// Content widths, like itihasa.io: tools read as a centred, embedded
/// panel rather than stretching edge to edge on wide monitors.
const double kReaderMaxWidth = 880; // player / single-verse reader
const double kPageMaxWidth =
    1200; // catalog, chapter list, full adhyāya, header

/// Centres [child] and caps its width; full width below the cap.
class ContentWidth extends StatelessWidget {
  const ContentWidth(
      {super.key, required this.child, this.maxWidth = kPageMaxWidth});

  final Widget child;
  final double maxWidth;

  @override
  Widget build(BuildContext context) => Align(
        alignment: Alignment.topCenter,
        child: ConstrainedBox(
          constraints: BoxConstraints(maxWidth: maxWidth),
          child: child,
        ),
      );
}
