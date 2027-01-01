# Eitaa DM

Dashboard + Android app (Farsi, right-to-left) for one Eitaa account: scan your private chats in batches of 1000, pick recipients,
send text, photo, video, voice, audio or any file to all of them. Files are uploaded to your Saved Messages once and
then copied to each person server-side, so nothing is uploaded again.

Uses the unofficial [Fnc-Eitaa](https://github.com/Mehrab-dev/Fnc-Eitaa) client (MIT, vendored in `vendor/`).
It logs in as you. Eitaa can limit or ban the account for bulk messaging. Use at your own risk.

## Android app
Download `eitaa-dm.apk` from the [latest release](../../releases/latest), allow "install unknown apps", install.
First start takes a few seconds while the built-in server starts. Say yes to notifications and to "run in the
background", otherwise Android may stop a long send. Downloads (batch files, reports) go to `Downloads/EitaaDM`.
The app keeps running while the screen is off. Quit it from the notification.

## Desktop
    cd server
    python3 -m venv venv && . venv/bin/activate
    pip install -r requirements.txt
    DASH_PASSWORD=choose-one uvicorn app:app --host 127.0.0.1 --port 8099
Open http://127.0.0.1:8099 (any user name, password = DASH_PASSWORD). Install `ffmpeg` to turn mp3/other audio into
real voice messages (without it they are sent as audio files). Run one process only.

## Build the APK yourself
Push to `main`; the GitHub Action builds and publishes a release. It needs two repository secrets,
`KEYSTORE_B64` (base64 of a signing keystore, alias `eitaadm`) and `KEYSTORE_PASSWORD`.
Keep the same keystore forever, or new builds cannot be installed over old ones.

## Layout
`server/` the dashboard (FastAPI) · `android/` the app (Kotlin + Chaquopy) · `vendor/fnceitaa/` the Eitaa client ·
`android/assemble.sh` copies the shared code into the app before a build.

## New: forward last Saved Messages item

In the compose panel choose **آخرین پیام ذخیره‌شده**, press **خواندن آخرین پیام از پیام‌های ذخیره‌شده**, review the preview, pick recipients, then send. The app copies or forwards that existing message (no re-upload). Optional checkbox shows the «forwarded from» label.
