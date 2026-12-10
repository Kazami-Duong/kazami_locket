# Shadowrocket: 2026-12-10 08:24:15
[General]
bypass-system = true
skip-proxy = *.local, *.crashlytics.com
tun-excluded-routes = 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12
update-url = https://module-ios.netlify.app/All_In_One.conf

[Rule]
AND,((DOMAIN-SUFFIX,spotify.com),(PROTOCOL,QUIC)),REJECT
DOMAIN,aet.spotify.com,REJECT
AND,((DOMAIN-SUFFIX,googlevideo.com),(PROTOCOL,UDP)),REJECT
AND,((DOMAIN,youtubei.googleapis.com),(PROTOCOL,UDP)),REJECT
AND,((DOMAIN,api.locketcamera.com),(PROTOCOL,UDP),(DEST-PORT,443)),REJECT
AND,((DOMAIN,us-central1-locket-4252a.cloudfunctions.net),(PROTOCOL,UDP),(DEST-PORT,443)),REJECT
AND,((DOMAIN,firebaseremoteconfig.googleapis.com),(PROTOCOL,UDP),(DEST-PORT,443)),REJECT

[URL Rewrite]
^https:\/\/(spclient\.wg|.*-spclient)\.spotify\.com(:443)?\/pendragon - reject-dict
^https:\/\/(?:spclient\.wg|[\w-]+-spclient)\.spotify\.com(?::443)?\/(?:ads\/|ad-logic\/|[^?#]*\/ad-on-app-open|premium-marketing\/upsellOffer) - reject
^https:\/\/api\.locketcamera\.com\/generateFilteredImage https://locket.dinhduyvinh.tech/generateFilteredImage 307

# Chặn quảng cáo Google Video
^https?:\/\/[\w-]+\.googlevideo\.com\/(?!(dclk_video_ads|videoplayback\?)).+&oad _ reject-200

# YouTube Ads
^https?:\/\/(www|s)\.youtube\.com\/api\/stats\/ads _ reject-200
^https?:\/\/(www|s)\.youtube\.com\/(pagead|ptracking) _ reject-200
^https?:\/\/s\.youtube\.com\/api\/stats\/qoe\?adcontext _ reject-200

# General Video Ad request
(^https?:\/\/[\w-]+\.googlevideo\.com\/(?!dclk_video_ads).+?)&ctier=L(&.+?),ctier,(.+) $1$2$3 302

[Header Rewrite]
http-request ^https?://api.revenuecat.com/.+/(receipts$|subscribers/?(.*?)*$) header-del x-revenuecat-etag
http-request ^https?://api.revenuecat.com/.+/(receipts$|subscribers/?(.*?)*$) header-del X-RevenueCat-ETag
http-request ^https:\/\/(spclient\.wg\.spotify\.com|.*-spclient\.spotify\.com(:443)?)\/user-customization-service\/v1\/customize$ header-del if-none-match

[Map Local]
^https?:\/\/[\w-]+\.googlevideo\.com\/initplayback.+&oad data-type=text data="" status-code=200

[Script]

#Sub-Store
#hostname = sub.store
Sub-Store Core = type=http-request,pattern=^https?:\/\/sub\.store\/((download)|api\/(preview|sync|(utils\/node-info))),script-path=https://github.com/sub-store-org/Sub-Store/releases/latest/download/sub-store-1.min.js,requires-body=true,timeout=120
Sub-Store Simple = type=http-request,pattern=^https?:\/\/sub\.store,script-path=https://github.com/sub-store-org/Sub-Store/releases/latest/download/sub-store-0.min.js,requires-body=true
Sub-Store Sync = type=cron,cronexp=0 0 * * *,wake-system=1,timeout=120,script-path=https://github.com/sub-store-org/Sub-Store/releases/latest/download/cron-sync-artifacts.min.js
#************************************#

#Youtube Premium (Search|Play Page|Short Video ||| PiP|Background Play)
#hostname = *.googlevideo.com, youtubei.googleapis.com
youtube.request = type=http-request,pattern=^https:\/\/youtubei\.googleapis\.com\/youtubei\/v1\/(browse|next|player|reel\/reel_watch_sequence|get_watch),requires-body=1,max-size=-1,binary-body-mode=1,engine=jsc,script-path=https://module-ios.netlify.app/js/youtube.response.js
youtube.response = type=http-response,pattern=^https:\/\/youtubei\.googleapis\.com\/(youtubei\/v1\/(browse|next|player|search|reel\/reel_watch_sequence|guide|account\/get_setting|get_watch))(\?(.*))?$,requires-body=1,max-size=-1,binary-body-mode=1,engine={{{script}}},script-path=https://module-ios.netlify.app/js/youtube.response.js,argument="{"lyricLang":"vi","captionLang":"vi","blockUpload":true,"blockImmersive":true,"debug":false}"
#************************************#

#SpotifyPremium
#hostname = spclient.wg.spotify.com
Spotify gabo = type=http-request, pattern=^https:\/\/(.*-spclient\.spotify\.com(:443)?|spclient\.wg\.spotify\.com)\/gabo-receiver-service, script-path=https://module-ios.netlify.app/js/Spotify/spot-gabo.js, timeout=10
Spotify search ads = type=http-response, pattern=^https:\/\/(spclient\.wg\.spotify\.com|.*-spclient\.spotify\.com(:443)?)\/browsita\/v.\/browse, script-path=https://module-ios.netlify.app/js/Spotify/spot-NoSearchAd.js, requires-body=true, binary-body-mode=true, timeout=10
Spotify home ads = type=http-response, pattern=^https:\/\/(spclient\.wg\.spotify\.com|.*-spclient\.spotify\.com(:443)?)\/casita\/v.\/home\/, script-path=https://module-ios.netlify.app/js/Spotify/spot-NoHomeAd.js, requires-body=true, binary-body-mode=true, timeout=10, argument=hide_podcast_recs="{{{hide_podcast_recs}}}"
Spotify scroll ads = type=http-response, pattern=^https:\/\/(spclient\.wg\.spotify\.com|.*-spclient\.spotify\.com(:443)?)\/scrollsita\/v.\/scroll\/spotify, script-path=https://module-ios.netlify.app/js/Spotify/spot-NoScrollAd.js, requires-body=true, binary-body-mode=true, timeout=10
Spotify protobuf (bootstrap and customize) = type=http-response, pattern=^https:\/\/(spclient\.wg\.spotify\.com|.*-spclient\.spotify\.com(:443)?)\/(bootstrap\/v1\/bootstrap|user-customization-service\/v1\/customize)(\?.*)?$, script-path=https://module-ios.netlify.app/js/Spotify/spot-proto-ev3.js, requires-body=true, binary-body-mode=true, timeout=10
Spotify protobuf (app 9.1.98+ configuration and attributes) = type=http-response, pattern=^https:\/\/(?:spclient\.wg|[\w-]+-spclient)\.spotify\.com(?::443)?\/(?:remote-config-resolver\/v\d+\/configuration|nebula\/v\d+\/configuration\/attributes)(?:\?[^#]*)?$, script-path=https://module-ios.netlify.app/js/Spotify/spot-proto-ev3.js, requires-body=true, binary-body-mode=true, timeout=10
#************************************#

#SoundCloudGo+
#hostname= api-mobile.soundcloud.com
SoundCloudGo+ = type=http-response,pattern=https://api-mobile.soundcloud.com/configuration/ios,requires-body=1,script-path=https://module-ios.netlify.app/js/SoundCloudGoPlus.js
#************************************#

#VSCO
#hostname = api.revenuecat.com
VSCO = type=http-request, pattern=^https://api.revenuecat.com/.+/(receipts$|subscribers/?(.*?)*$), script-path=https://module-ios.netlify.app/js/VSCO.js, requires-body=true, max-size=-1, timeout=60
#************************************#

#AlightMotion
#hostname = us-central1-alight-creative.cloudfunctions.net
AlightMotion = type=http-response,script-path=https://module-ios.netlify.app/js/AlightMotion.js,pattern=^https:\/\/us-central1-alight-creative\.cloudfunctions\.net\/getAccountStatusAndLicenses,max-size=131072,requires-body=true,timeout=10,enable=true
#************************************#

#PicsArt
#hostname = api.picsart.com
PicsArt = type=http-request,pattern=^https:\/\/api\.picsart\.com\/gw-v2\/shop\/subscription\/apple\/purchases,script-path=https://module-ios.netlify.app/js/PicsArt.js,requires-body=true,timeout=60
PicsArtStorages = type=http-request,pattern=^https:\/\/api\.picsart\.com\/gw-v2\/cloud-storage\/v1\/me\/storages,script-path=https://module-ios.netlify.app/js/PicsArtStorages.js,requires-body=true,timeout=60
#************************************#

#Wink
#hostname = api-sub.meitu.com
Wink = type=http-response,pattern=^https:\/\/api-sub\.meitu\.com\/v2\/user\/vip_info_by_group\.json,requires-body=1,script-path=https://module-ios.netlify.app/js/WinkVipCrack.js
#************************************#

#Truecaller
#hostname = premium*.truecaller.com
Truecaller = type=http-response,pattern=^https:\/\/premium-[^.]+\.truecaller\.com\/v\d+\/(subscriptions\/status|products\/apple)(\?.*)?$,requires-body=1,max-size=0,script-path=https://module-ios.netlify.app/js/TrueCaller.js
#************************************#

#Lightroom
#hostname =  photos.adobe.io
Lightroom = type=type=http-response,pattern=^https:\/\/photos\.adobe\.io\/v\d\/(accounts|subscriptions|entitlements|profile|me|commerce|receipts),requires-body=1,max-size=0,script-path=https://module-ios.netlify.app/js/lightroom.js,script-update-interval=86400
#************************************#

#Kinemaster
#hostname =  api-account.kinemasters.com
Kinemaster = type=http-response,pattern=^https:\/\/api-account\.kinemasters\.com\/v\d\/user\/subscribe$,requires-body=1,max-size=0,script-path=https://module-ios.netlify.app/js/Kinemaster.js
#************************************#

#CamScanner
#hostname = ap*.intsig.net
Camscanner = requires-body=1,script-path=https://module-ios.netlify.app/js/camScanner.js,type=http-response,pattern= https:\/\/(api|api-cs.*)\.intsig\.net\/purchase\/cs\/query_property\?
#************************************#

#BeautyPlus
#hostname = api.mr.pixocial.com, newbeee-api.beautyplus.com
BeautyPlus = type=http-response, pattern=https:\/\/(api\.mr\.pixocial\.com\/v1\/manual_unlock|newbeee-api\.beautyplus\.com\/api\/v1\/asset\/balance), script-path=https://module-ios.netlify.app/js/BeautyPlus.js, requires-body=true, max-size=-1, timeout=60
#************************************#

#LocketGold
# hostname = api.revenuecat.com, firebaseremoteconfig.googleapis.com, api.locketcamera.com, us-central1-locket-4252a.cloudfunctions.net

# RevenueCat
locket_revenuecat = type=http-response, pattern=^https:\/\/api\.revenuecat\.com\/.+\/(receipts|subscribers), script-path=https://locket.dinhduyvinh.tech/js/Locket_Duyvinh09.js, requires-body=true, max-size=-1, timeout=60

# Xóa header cache
locket_delete_header = type=http-request, pattern=^https:\/\/(api\.revenuecat\.com|firebaseremoteconfig\.googleapis\.com)\/.+, script-path=https://locket.dinhduyvinh.tech/js/deleteHeader.js, timeout=60

# Firebase Remote Config
locket_unlocked = type=http-response, pattern=^https:\/\/firebaseremoteconfig\.googleapis\.com\/.+, script-path=https://locket.dinhduyvinh.tech/js/Locket_Unlocked.js?widget_frame=https%3A%2F%2Fi.ibb.co%2F1Yt1Dzzy%2FShin-chan-1.png, requires-body=true, max-size=-1, timeout=60

# AI Filter / Photobooth
locket_filters = type=http-request, pattern=^https:\/\/(api\.locketcamera\.com|us-central1-locket-4252a\.cloudfunctions\.net)\/(?:[^?#]*\/)?generateFilteredImage(?:\?.*)?$, script-path=https://locket.dinhduyvinh.tech/js/Locket_Filters.js, requires-body=true, max-size=-1, timeout=120
#************************************#

#RevenueCatVip
#hostname = api.revenuecat.com
RevenueCatVip = type=http-response, pattern=^https:\/\/api\.(revenuecat|rc-backup)\.com\/.+\/(receipts$|subscribers\/[^/]+$), script-path=https://module-ios.netlify.app/js/revenuecat.js, requires-body=true, max-size=-1, timeout=60
#RevenueCatDeleteHeader = type=http-request, pattern=^https:\/\/api\.(revenuecat|rc-backup)\.com\/.+\/(receipts|subscribers), script-path=https://module-ios.netlify.app/js/deleteHeader.js, timeout=60
#************************************#

#iTunes
#hostname = buy.itunes.apple.com
iTunes = type=http-response, pattern=^https?:\/\/buy\.itunes\.apple\.com\/verifyReceipt$, script-path=https://module-ios.netlify.app/js/iTunes.js, requires-body=true, max-size=-1, timeout=60
#************************************#

#Snow
#hostname = user-snow-api.snow.me
Snow = type=http-response, pattern=^https?:\/\/user-snow-api\.snow\.me\/v\d\/purchase\/subscription\/subscriber\/status, script-path=https://module-ios.netlify.app/js/Snow.js, requires-body=true, max-size=-1, timeout=60
#************************************#

#Meitu
#hostname = h5.xiuxiu.meitu.com, api.xiuxiu.meitu.com
Meitu = type=http-response,pattern=^https?:\/\/(h5|api)\.xiuxiu\.meitu\.com\/v\d\/(h\d\/vip|vip|user)\/,requires-body=1,script-path=https://module-ios.netlify.app/js/MeiTuXiuXiu.js
#************************************#

#Doulingo
#hostname = ios-api-*.duolingo.com, ios-api-*.duolingo.cn, api*.duolingo.com, api*.duolingo.cn
Duolingo = type=http-response, pattern=^https?:\/\/(ios-api-[a-z0-9-]+|api\d+)\.duolingo\.c(n|om)\/2023-05-23\/(batch|users\/[^\/?#]+)(?:[?#]|$), script-path=https://module-ios.netlify.app/js/Duolingo.js, requires-body=1, max-size=31457280, timeout=120
#************************************#

[MITM]
ca-passphrase = uL7LFhPN
enable = true
ca-p12 = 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
hostname = %APPEND% *.googlevideo.com, youtubei.googleapis.com, www.youtube.com, s.youtube.com, -redirector*.googlevideo.com, premium*.truecaller.com, sub.store, api.revenuecat.com, api.locketcamera.com, firebaseremoteconfig.googleapis.com, api.rc-backup.com, buy.itunes.apple.com, spclient.wg.spotify.com, *-spclient.spotify.com, *spclient.spotify.com, api-mobile.soundcloud.com, *spclient.spotify.com, api-mobile.soundcloud.com, api.picsart.com, us-central1-alight-creative.cloudfunctions.net, api-sub.meitu.com, photos.adobe.io, ap*.intsig.net, api-account.kinemasters.com, api.mr.pixocial.com, newbeee-api.beautyplus.com, user-snow-api.snow.me, h5.xiuxiu.meitu.com, api.xiuxiu.meitu.com, gs-loc.apple.com, gs-loc-cn.apple.com, bluedot.is.autonavi.com, bluedot.is.autonavi.com.gds.alibabadns.com, ios-api-*.duolingo.com, ios-api-*.duolingo.cn, api*.duolingo.com, api*.duolingo.cn, us-central1-locket-4252a.cloudfunctions.net

