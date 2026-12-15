-keep class hev.htproxy.** { *; }
-keep class com.modbox.vpn.model.** { *; }

# Gson
-keepattributes Signature
-keepattributes *Annotation*
-keep class com.google.gson.** { *; }
-dontwarn com.google.gson.**
