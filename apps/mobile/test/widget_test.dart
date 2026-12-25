import 'package:flutter_test/flutter_test.dart';
import 'package:zyro_connect/main.dart';

void main() {
  testWidgets('ZYRO Connect V2 renders auth gate with OTP, Login, and Register options', (WidgetTester tester) async {
    await tester.pumpWidget(const ZyroConnectApp());
    expect(find.text('ZYRO Connect V2'), findsOneWidget);
    expect(find.text('OTP'), findsOneWidget);
    expect(find.text('Login'), findsOneWidget);
    expect(find.text('Register'), findsOneWidget);
    expect(find.text('Send OTP Code'), findsOneWidget);
  });
}
