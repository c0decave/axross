"""Our own small list of well-known tracker and ad SDKs.

Hand-written for axross (Apache-2.0) from the SDKs' public package names and
documented endpoints - not copied from the Exodus Privacy database, whose
data licence is not confirmed. A hit is a *signal* that an SDK is present
(a class prefix is in the code, a host is in the strings), not proof that it
is active. The list is small on purpose; the report names it as the source.
"""

from __future__ import annotations

LIST_NAME = "axross built-in (small)"

#: name -> (category, class-name prefixes, hosts, iOS framework / binary names)
TRACKERS: dict[str, tuple[str, tuple[str, ...], tuple[str, ...], tuple[str, ...]]] = {
    "Google Analytics": ("analytics", ("com.google.android.gms.analytics", "com.google.analytics"),
                         ("google-analytics.com", "ssl.google-analytics.com"), ("GoogleAnalytics",)),
    "Firebase Analytics": ("analytics", ("com.google.firebase.analytics",
                                         "com.google.android.gms.measurement"),
                           ("app-measurement.com",), ("FirebaseAnalytics",)),
    "Firebase Crashlytics": ("crash reporting", ("com.crashlytics", "com.google.firebase.crashlytics"),
                             ("crashlytics.com", "firebase-settings.crashlytics.com"),
                             ("FirebaseCrashlytics", "Crashlytics")),
    "Google AdMob": ("ads", ("com.google.android.gms.ads", "com.google.ads"),
                     ("googleadservices.com", "doubleclick.net", "googlesyndication.com"),
                     ("GoogleMobileAds",)),
    "Facebook Analytics": ("analytics", ("com.facebook.appevents",), ("graph.facebook.com",),
                           ("FBSDKCoreKit", "FacebookCore")),
    "Facebook Audience Network": ("ads", ("com.facebook.ads",), ("an.facebook.com",),
                                  ("FBAudienceNetwork",)),
    "Flurry": ("analytics", ("com.flurry",), ("flurry.com", "data.flurry.com"), ("Flurry",)),
    "AppsFlyer": ("attribution", ("com.appsflyer",), ("appsflyer.com",), ("AppsFlyerLib",)),
    "Adjust": ("attribution", ("com.adjust.sdk",), ("adjust.com", "adjust.io"), ("Adjust",)),
    "Branch": ("attribution", ("io.branch",), ("branch.io", "app.link"), ("Branch",)),
    "Kochava": ("attribution", ("com.kochava",), ("kochava.com",), ("KochavaCore",)),
    "Singular": ("attribution", ("com.singular.sdk",), ("singular.net",), ("Singular",)),
    "Mixpanel": ("analytics", ("com.mixpanel",), ("mixpanel.com",), ("Mixpanel",)),
    "Amplitude": ("analytics", ("com.amplitude",), ("amplitude.com",), ("Amplitude",)),
    "Segment": ("analytics", ("com.segment.analytics",), ("segment.io", "segment.com"),
                ("Segment",)),
    "Heap": ("analytics", ("com.heapanalytics",), ("heapanalytics.com",), ("Heap",)),
    "Countly": ("analytics", ("ly.count.android",), (), ("Countly",)),
    "Matomo": ("analytics", ("org.matomo.sdk", "org.piwik.sdk"), (), ("MatomoTracker",)),
    "Yandex Metrica": ("analytics", ("com.yandex.metrica",), ("appmetrica.yandex.com",
                                                              "mc.yandex.ru"), ("YandexMobileMetrica",)),
    "Baidu Mobstat": ("analytics", ("com.baidu.mobstat",), ("hm.baidu.com",), ()),
    "Umeng": ("analytics", ("com.umeng",), ("umeng.com", "umsns.com"), ("UMCommon",)),
    "Tencent Stat": ("analytics", ("com.tencent.stat",), ("pingtcss.qq.com",), ()),
    "Microsoft App Center": ("analytics", ("com.microsoft.appcenter",), ("in.appcenter.ms",),
                             ("AppCenter",)),
    "Sentry": ("crash reporting", ("io.sentry",), ("sentry.io",), ("Sentry",)),
    "Bugsnag": ("crash reporting", ("com.bugsnag",), ("bugsnag.com",), ("Bugsnag",)),
    "New Relic": ("crash reporting", ("com.newrelic.agent",), ("newrelic.com",), ("NewRelicAgent",)),
    "Instabug": ("crash reporting", ("com.instabug",), ("instabug.com",), ("Instabug",)),
    "Datadog": ("crash reporting", ("com.datadog.android",), ("datadoghq.com",), ("DatadogCore",)),
    "OneSignal": ("push", ("com.onesignal",), ("onesignal.com",), ("OneSignal",)),
    "Braze (Appboy)": ("engagement", ("com.braze", "com.appboy"), ("braze.com", "appboy.com"),
                       ("Appboy_iOS_SDK", "BrazeKit")),
    "CleverTap": ("engagement", ("com.clevertap",), ("clevertap-prod.com",), ("CleverTapSDK",)),
    "Airship": ("engagement", ("com.urbanairship",), ("urbanairship.com", "airship.com"),
                ("AirshipCore",)),
    "Pushwoosh": ("push", ("com.pushwoosh",), ("pushwoosh.com",), ("Pushwoosh",)),
    "Leanplum": ("engagement", ("com.leanplum",), ("leanplum.com",), ("Leanplum",)),
    "Unity Ads": ("ads", ("com.unity3d.ads", "com.unity3d.services"), ("unityads.unity3d.com",),
                  ("UnityAds",)),
    "AppLovin": ("ads", ("com.applovin",), ("applovin.com",), ("AppLovinSDK",)),
    "ironSource": ("ads", ("com.ironsource",), ("ironsrc.com", "supersonicads.com"),
                   ("IronSource",)),
    "Vungle": ("ads", ("com.vungle",), ("vungle.com",), ("VungleSDK", "VungleAdsSDK")),
    "Chartboost": ("ads", ("com.chartboost",), ("chartboost.com",), ("Chartboost",)),
    "InMobi": ("ads", ("com.inmobi",), ("inmobi.com",), ("InMobiSDK",)),
    "MoPub": ("ads", ("com.mopub",), ("mopub.com",), ("MoPubSDK",)),
    "Smaato": ("ads", ("com.smaato",), ("smaato.net",), ("SmaatoSDKCore",)),
    "StartApp": ("ads", ("com.startapp",), ("startappservice.com",), ("StartApp",)),
    "Tapjoy": ("ads", ("com.tapjoy",), ("tapjoy.com",), ("Tapjoy",)),
    "AdColony": ("ads", ("com.adcolony",), ("adcolony.com",), ("AdColony",)),
    "Fyber": ("ads", ("com.fyber",), ("fyber.com",), ("FyberSDK",)),
    "Mintegral": ("ads", ("com.mbridge",), ("mintegral.com",), ("MTGSDK",)),
    "Pangle (ByteDance)": ("ads", ("com.bytedance.sdk.openadsdk",), ("pangle.io", "byteoversea.com"),
                           ("BUAdSDK", "PAGAdSDK")),
}


def match_classes(class_names) -> dict[str, list[str]]:
    """tracker name -> up to 5 class names that start with one of its prefixes."""
    hits: dict[str, list[str]] = {}
    for tracker, (_cat, prefixes, _hosts, _ios) in TRACKERS.items():
        for prefix in prefixes:
            for name in class_names:
                if name == prefix or name.startswith(prefix + "."):
                    bucket = hits.setdefault(tracker, [])
                    if len(bucket) < 5:
                        bucket.append(name)
                    break
    return hits


def match_hosts(hosts) -> dict[str, list[str]]:
    hits: dict[str, list[str]] = {}
    for tracker, (_cat, _prefixes, signatures, _ios) in TRACKERS.items():
        for host in hosts:
            low = host.lower()
            if any(low == s or low.endswith("." + s) for s in signatures):
                bucket = hits.setdefault(tracker, [])
                if host not in bucket and len(bucket) < 5:
                    bucket.append(host)
    return hits


def match_ios(names) -> dict[str, list[str]]:
    hits: dict[str, list[str]] = {}
    for tracker, (_cat, _prefixes, _hosts, frameworks) in TRACKERS.items():
        for name in names:
            if name in frameworks:
                hits.setdefault(tracker, []).append(name)
    return hits


def category_of(tracker: str) -> str:
    return TRACKERS[tracker][0]
