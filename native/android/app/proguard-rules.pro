# Strata Dual-Link Android Release ProGuard / R8 Keep Rules

-keepattributes *Annotation*,JavascriptInterface
-keep class io.strata.duallink.** { *; }
-keepclassmembers class io.strata.duallink.** { *; }
-keepclassmembers class * {
    @android.webkit.JavascriptInterface <methods>;
}

# Keep Android VpnService and Activity entrypoints
-keep public class * extends android.app.Activity
-keep public class * extends android.net.VpnService

# Keep Kotlin Coroutines internal atomic/dispatcher references
-keepnames class kotlinx.coroutines.internal.MainDispatcherFactory {}
-keepnames class kotlinx.coroutines.CoroutineExceptionHandler {}
-dontwarn kotlinx.coroutines.**
