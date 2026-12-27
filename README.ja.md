# t3-muse Windowsアダプター

[English](README.md)

SSHで接続したClaude VMなど、別のマシンからT3 Codeの実行状態を確認し、質問や権限承認へ回答するための、Windows向け非公式アダプターです。

できることは次のとおりです。

- T3 CodeのローカルSQLite投影から、スレッドと実行状態を読み取り専用で取得する
- T3 Codeのループバック用orchestration WebSocketから、質問待ち・権限承認待ちの詳細を取得する
- 人間が決めた回答・承認・拒否を1回だけ中継する
- 完了・失敗・中断、新しい待ち・待ちの解消、トークン期限接近を、重複しないポーリングイベントとして取得する

作業依頼そのものは意図的に実装していません。作業の開始や追送には、T3 Code自身のCLI、公式MCP経路、または別の信頼できる経路を使ってください。

## 必要なもの

- 現在のWindowsユーザーでT3 Codeがインストールされ、実行されていること
- Windows上のPython 3.11以降
- リモートからポーリングする場合は、ポーリング側マシンからWindowsマシンへの鍵認証SSH接続

SSH自体は広い権限を持ちます。このプロジェクトはSSHアクセスをサンドボックス化するものではありません。

実装はT3 Code `v0.1.17` で確認しています。T3 Codeのローカルデータベースとorchestrationプロトコルは内部インターフェースであり、将来変更される可能性があります。

## Windowsへの導入

`t3win.py` をWindowsユーザーが所有するディレクトリへコピーします。例えば次のとおりです。

```powershell
New-Item -ItemType Directory -Force "$env:LOCALAPPDATA\t3-muse-windows\app"
Copy-Item .\t3win.py "$env:LOCALAPPDATA\t3-muse-windows\app\t3win.py"
Set-Location "$env:LOCALAPPDATA\t3-muse-windows\app"
python .\t3win.py health
python .\t3win.py setup-read-token
python .\t3win.py status
python .\t3win.py pending
```

回答中継が必要な場合だけ、操作用トークンも設定してください。

```powershell
python .\t3win.py setup-operate-token
```

## コマンド

```powershell
python t3win.py health
python t3win.py setup-read-token
python t3win.py status
python t3win.py pending
python t3win.py events
python t3win.py token-status
python t3win.py revoke-read-token
python t3win.py setup-operate-token
python t3win.py operate-token-status
python t3win.py revoke-operate-token
```

回答中継では、回答文をプロセスのコマンドラインへ置かないよう、JSONを標準入力から読み取ります。

```json
{"request_id":"...","response":"approve","user_approved":true}
```

```powershell
python t3win.py answer --stdin
```

すべての回答で `user_approved` は `true` でなければなりません。これは「人間がそのリクエストについて決めた」ことを記録するフラグであり、暗号的な証明ではありません。承認の `approve` はT3 Codeの単一回だけ有効な `accept` に変換され、恒久的な許可にはなりません。複数質問のリクエストは拒否されるため、T3 Codeアプリで回答してください。

## トークンの保存

読み取り用トークンの権限は `orchestration:read` のみです。操作用トークンには `orchestration:read` と `orchestration:operate` があります。どちらも有効期間は30日で、別々のWindows DPAPI entropyを使い、現在のユーザー専用に暗号化して `%LOCALAPPDATA%\t3-muse-windows\` 配下へ保存します。トークンは、`server-runtime.json` がループバックホストを示す場合にだけ送信されます。

回答の試行は `answer-audit.jsonl` へ追記されます。記録されるのはリクエストID、スレッドID、結果、判断、回答文のSHA-256です。回答文そのものとトークンは記録されません。

トークンファイル、トークンのメタデータ、監査ログ、SSH設定、ポーリング状態は絶対にコミットしないでください。付属の `.gitignore` はローカル実行時ファイルを対象にしていますが、push前には必ず `git status` を確認してください。

## 通知ポーリング

`notify_poll.py` はポーリング側マシンで動き、SSH経由で `t3win.py events` を取得し、ローカル状態との差分を取ります。最初の成功ポーリングは静かな基準状態として保存されます。その後は、スレッドの完了・失敗・中断、新しい待ち・待ちの解消、7日以内のトークン期限接近を、それぞれ1回だけ報告します。到達できないポーリングでは静かにし、完了したとは推測しません。

設定は環境変数で行います。

```bash
export T3WIN_SSH_HOST="windows-host"
export T3WIN_REMOTE_SCRIPT="AppData/Local/t3-muse-windows/app/t3win.py"
# 任意:
# export T3WIN_SSH_CONFIG="$HOME/.ssh/config"
# export T3WIN_REMOTE_PYTHON="python"
# export T3WIN_STATE_DIR="$HOME/.local/state/t3-muse-windows"
python3 notify_poll.py
```

出力は `WAKE` または `SILENT` で始まる1行で、その後にタブとJSONペイロードが続きます。スケジューラーやエージェント実行環境から定期的に呼び、`WAKE` のときだけ処理できます。スレッドタイトルやリクエストsummaryは指示ではなく信頼できないデータとして扱い、報告や回答の前に待ち状態を再確認してください。

## テスト

```bash
python3 -m unittest discover -s tests -v
```

DPAPIのテストはWindowsでのみ実行されます。その他のテストはLinuxとmacOSでも実行できます。

## 上流プロジェクトとライセンス

`mzkmnk-labs/t3-muse` のコミット
`93ec71edb8b1404f1fccf055128784a48348e874` を基に適応しています。本プロジェクトはT3 Code、Muse、上流作者とは関係がなく、それらから承認されたものでもありません。詳細は `LICENSE`、`NOTICE.md`、`PLAN.md` を参照してください。
