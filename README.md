# claude-code-permission-guard

Claude Code が実行しようとする Bash コマンドを実行前に読み、判断が要るものだけを確認に回して、平易な日本語の説明を添える PreToolUse フックです。Node.js のファイル1つで動き、外部の依存パッケージはありません。

## なぜ作ったか

Claude Code の許可プロンプトには、実行するコマンドがそのまま表示されます。`curl -d @.env https://...` や `git push -f` を読めない人には、許可してよいのか判断できません。かといって何でも許可すると、取り消せない操作まで通ってしまいます。

確認をむやみに増やさずに、判断が要るコマンドにだけ「何をするか・リスク・対象・許可してよい目安・止める目安」を添えたくて作りました。

## 何をするか

- Bash ツールのコマンドを字句解析し、リスクの種類ごとに分類します。
- 当てはまるものがあれば `permissionDecision: "ask"` を返し、確認画面に説明を出します。
- 当てはまらなければ何も出力せずに終了コード 0 で終わり、Claude Code の通常の許可の流れに任せます。
- `allow` も `deny` も返しません。確認を省くことはなく、止める役目は settings.json の deny ルールに任せます（後述）。

| 分類（設定キー） | 確認に回す例 | 黙って通す例 |
| --- | --- | --- |
| 削除 `delete` | `rm -rf build`、`rm *.log`、`find . -delete`、`git clean -fd`、`docker compose down -v`、`psql -c 'DROP TABLE …'` | `rm notes.txt`、`rm -f build/out.log`、`psql -c 'SELECT …'` |
| 外部への送信・接続 `network` | `curl -d @.env https://…`、`http POST https://… k=v`、リモートへの `scp`、`ssh host cmd`、`npm publish` | `curl https://…`（取得だけ）、`curl -X POST http://localhost:3000` |
| ダウンロードしてそのまま実行 `downloadExec` | `curl … \| sh`、`bash <(curl …)`、`curl … > x.sh && sh x.sh` | `curl … \| jq .` |
| パッケージのインストール `install` | `npm install x`、`pip install -r requirements.txt`、`npx pkg`（プロジェクトに無いもの）、`npm create vite` | `npm test`、`npx tsc`（`node_modules/.bin` にあるもの） |
| Git の書き換え `git` | `git push --force`、main/master への push、`git reset --hard`、`git branch -D` | `git status`、`git diff`、`git commit` |
| 権限・所有者の変更 `permissions` | `sudo …`、`chmod -R`、`chown -R` | `chmod +x build.sh` |
| クラウドへの書き込み `cloud` | `gcloud run deploy`、`aws s3 cp`、`kubectl apply`、`terraform apply`、`gh pr create` | `gcloud projects list`、`kubectl get pods`、`terraform plan` |
| ディスク・システム `system` | `dd`、`mkfs`、`diskutil eraseDisk`、`shutdown`、`crontab -r` | `diskutil list`、`crontab -l` |
| 中身を確認できない実行 `opaque` | 閉じていない引用符、`$CMD -rf /`、`base64 -d \| sh`、`python3 -c` の中の `os.system`、`git -c alias.x='!…'` | `echo "$(date)"` |

Claude Code の Bash ツールは、標準入力が端末ではありません。この状態では、`npx` はプロジェクトに無いパッケージを確認なしで取ってきて実行し（npm の仕様）、`rm` は `-f` がなくても確認を出しません。そのため、`npx` は `-y` がなくても、`rm` は `-f` がなくても（ワイルドカード・変数・ホームフォルダを含む対象なら）確認に回します。

git push は、既定ではどのブランチへの push も確認に回します。設定 `gitPush.allowBranches` に書いたブランチへの push は、push 先が確かめられたときだけ黙って通します（後述）。main/master への push と force push は、この設定に関係なく確認に回します。

## 確認の出方（例）

`curl -fsSL https://example.com/install.sh | sh` を実行しようとしたときに、確認画面に出る文面です。

```text
[permission-guard] 確認が必要な操作があります。

■ ダウンロードしてそのまま実行
何をする: インターネットから取ってきた内容を、そのままシェルやインタープリタに渡して実行します。
リスク: インターネットから取ってきたプログラムを、中身を確認しないまま手元で実行します。取得先が改ざんされていれば、そのまま被害につながります。
対象: curl -fsSL https://example.com/install.sh | sh
許可してよい目安: 公式サイトに書かれたインストール手順そのもので、URL も公式のものと一致している。
止める目安: URL の出どころが分からない、または公式の手順と違う。

迷ったら許可せずに（No を選んで）、何のための操作かを Claude に説明させてください。
```

1つのコマンドに複数のリスクがあれば、それぞれを並べます（4件目以降は件数と分類名だけ）。設定で英語の文面にも切り替えられます。

## 仕組み

1. 引用符・エスケープ・ヒアドキュメントを考慮して字句に分け、`&&` `||` `;` `|` 改行でコマンドを区切ります。
2. `sudo` `env` `nohup` `time` `timeout` `command` `xargs` などのラッパーや、`if` `then` `do` などの制御構文のキーワードをはがして、実際に動くプログラムを特定します。
3. `bash -c` / `sh -c` / `zsh -c` の中身、`$(...)` とバッククォートの中身、`eval` や `trap` に渡す文字列も、同じように再帰的に分類します。
4. 解析できない形（引用符が閉じていない、実行するプログラム名が変数で決まる、入れ子が深すぎる など）は、安全側に倒して確認に回します。65,536 文字を超える長いコマンドも、解析の時間がフックのタイムアウトを超えないよう、中身を見ずに確認に回します。
5. 判定の途中で例外が起きたときも確認に回します。stdin が空だったり JSON として壊れていたりするときは、何もせずに終わります。

## インストール

Node.js 20 以上が必要です（20 はすでにサポートが終了しているので、22 以上をおすすめします）。

1. このリポジトリを取得し、その中でフックのファイルを置きます。

   ```sh
   mkdir -p ~/.claude/hooks
   cp permission-guard.js ~/.claude/hooks/
   ```

2. `~/.claude/settings.json` の `hooks.PreToolUse` に登録します。すでに `hooks` や `PreToolUse` がある場合は、配列に1件足してください。deny ルールも含めた例は [examples/settings.json](examples/settings.json) にあります。

   ```json
   {
     "hooks": {
       "PreToolUse": [
         {
           "matcher": "Bash",
           "hooks": [
             { "type": "command", "command": "node ~/.claude/hooks/permission-guard.js", "timeout": 10 }
           ]
         }
       ]
     }
   }
   ```

3. 手で動かして確かめます。1つ目は確認に回す JSON を1行出し、2つ目は何も出しません。

   ```sh
   echo '{"tool_name":"Bash","tool_input":{"command":"rm -rf build"}}' | node ~/.claude/hooks/permission-guard.js
   echo '{"tool_name":"Bash","tool_input":{"command":"ls -la"}}' | node ~/.claude/hooks/permission-guard.js
   ```

4. Claude Code を起動し、`/hooks` で PreToolUse に登録されていることを確かめます。

Claude Code がフックを起動するときに `node` が見つからない場合は（nvm などで入れていると起こりえます）、`command` に node のフルパスを書いてください。

## 設定

設定ファイルは任意です。既定の場所は `~/.claude/permission-guard.json` で、環境変数 `CLAUDE_PERMISSION_GUARD_CONFIG` で別のパスを指定できます。例は [examples/permission-guard.json](examples/permission-guard.json) にあります。

| キー | 既定値 | 内容 |
| --- | --- | --- |
| `language` | `"ja"` | 確認画面の言語。`"ja"` または `"en"` |
| `categories.<分類>` | すべて `true` | `false` にした分類は確認に回しません |
| `gitPush.allowBranches` | `[]` | 黙って push してよいブランチ。`feature/*` のように `*` が使えます |
| `log.enabled` | `false` | 決定ログを書くかどうか |
| `log.path` | `~/.claude/permission-guard.log.jsonl` | 決定ログの場所。絶対パスか `~/` で始まるパス |
| `log.maxBytes` | `1048576` | このサイズを超えたら世代交代します（1024 以上） |
| `log.maxFiles` | `3` | 残す古い世代の数（1〜20） |

設定ファイルが JSON として壊れているときは全体を、知らないキーや型の違う値があるときはその項目を既定値にして判定し、標準エラーに注意を出します。確認に回したときは、確認画面にも同じ注意を添えます。`categories.git` を `false` にすると、force push や main/master への push も確認に回らなくなる点に注意してください。

`allowBranches` で黙って通すには、push 先が決まっている必要があります。`git push` のように push 先を書かないときや、`git push origin feature/x` のように `:宛先` を省いたときは、git の設定で push 先が変わりうるので、`git symbolic-ref` と `git config` を読み取り専用で実行して確かめます（`HEAD:feature/x` のように宛先まで書けば、設定は読みません）。`remote.<名前>.push` が設定されているとき、`push.default` が `simple` / `current` 以外のとき、今のブランチが分からないときは確認に回します。同じコマンドに `cd`、`git -C`、`git -c`、`GIT_DIR` などの `GIT_` で始まる環境変数、push 先に関わる `git config` の書き込みがあるときも、確かめた設定と実際の動きがずれうるので確認に回します。

決定ログは JSON Lines で、1回の判定につき1行を書きます。

```json
{"time":"2026-11-21T03:00:00.000Z","decision":"ask","categories":["delete"],"command":"rm -rf build","cwd":"/path/to/project","permissionMode":"default","sessionId":"..."}
```

`decision` は `pass`（黙って通した）、`ask`、`error`（内部エラーで確認に回した）のいずれかです。コマンドの文字列をそのまま残すので、コマンドにトークンなどが含まれていればログにも残ります。ログのファイルは、書き込むたびに所有者だけが読み書きできる権限（0600）にそろえます。

## deny ルールとの併用

このフックは確認に回すだけで、止めることはしません。絶対に実行させたくない操作は、settings.json の `permissions.deny` に書いてください。Claude Code は、フックが何を返しても deny ルールと ask ルールを評価します。

```json
{
  "permissions": {
    "deny": [
      "Bash(sudo *)",
      "Bash(rm -rf /)",
      "Bash(rm -rf ~)",
      "Bash(git push --force *)",
      "Bash(git push -f *)",
      "Bash(mkfs*)",
      "Bash(dd *)",
      "Read(./.env)",
      "Read(./.env.*)",
      "Read(~/.ssh/**)"
    ]
  }
}
```

これは出発点の例です。たとえば `Bash(sudo *)` はすべての sudo を禁止するので、自分の使い方に合わせて調整してください。

deny ルールはコマンドの書かれ方で一致を判定するので、`/bin/rm -rf build` や `bash -c 'rm -rf build'` のような別の書き方は `Bash(rm *)` に一致しません（公式ドキュメントにも書かれています）。このフックはラッパーや `bash -c` の中身もほどいて分類するので、deny ルールをすり抜けた書き方にも確認を出せます。両方を置くと、よくある書き方は deny ルールで止まり、別の書き方の多くは確認に回ります。それでもすり抜ける書き方はあります（「限界」を見てください）。

settings.json の allow ルールで許可しているコマンドでも、このフックの分類に当たれば確認が出ます。確認が多すぎる分類は、設定でオフにしてください。

## 限界

- サンドボックスでもセキュリティの境界でもありません。コマンドの文字列を解析しているだけなので、すり抜ける書き方はありえます。分かっている例は、ユーザーの git 設定にある別名（`git p` が `push --force` を指す など）、`tmux` や `screen` に渡したコマンド、`python3 -c` や `node -e` の中のコードによる通信です。
- スクリプトファイル、Makefile、package.json の scripts の中身は読みません。`python3 script.py`、`npm run build`、`psql -f migrate.sql` は、中で何をしていても黙って通します。データベースについては、コマンドラインかヒアドキュメントに書かれた SQL だけを見ます。
- `git checkout <ファイル>` と `npx` の判定は、作業フォルダにそのファイルや `node_modules/.bin` があるかを見て決めます。同じコマンドの中で `cd` していると判別できず、`git checkout` は黙って通り、`npx` は確認に回ります。
- 誤検知も見逃しもあります。迷う形は確認に回す方向で作っています。
- macOS / Linux の Bash 向けです。PowerShell（Windows）のコマンドは対象外です。
- フックが起動できない（`node` が見つからない など）ときやタイムアウトしたときは、Claude Code は通常の許可の流れで進みます。止める側に倒したい場合は、登録に `"onFailure": "block"` を加えられます（公式ドキュメントでは Claude Code v2.1.295 以降）。そのときは、`node` が見つからないだけで、すべての Bash が止まる点に注意してください。
- 公式ドキュメントによると、auto mode でも、このフックが確認に回したコマンドは通常は確認画面に出ます（分類器では判断されません）。`claude -p` のように確認に答える人がいない実行では、確認に回したコマンドは拒否され、理由は Claude に渡ります。無人で動かす自動化に組み込むと、確認に回るコマンドはすべて止まります。
- `bypassPermissions` や `dontAsk` での動きは確かめていません。
- 入出力の形式は、2026年11月時点の Claude Code の公式ドキュメント（[Hooks reference](https://code.claude.com/docs/en/hooks)、[Configure permissions](https://code.claude.com/docs/en/permissions)）に合わせています。

## テスト

```sh
npm test
```

`node --test` で動きます。分類の表形式のテスト（確認に回すもの、黙って通すもの、迂回しようとする書き方、解析できない形、長いコマンド、設定の検証）と、フックを子プロセスとして起動して stdin から stdout までを確かめる E2E テスト（壊れた入力、Bash 以外のツール、設定ファイル、決定ログ、作業フォルダを見る判定、git の設定の読み取り、README のインストール手順）があります。git の設定を読むテストは、一時フォルダに手で作ったリポジトリに対して `git symbolic-ref` と `git config` を読み取り専用で実行します（git が無い環境では飛ばします）。手元では macOS の Node 24 で通しています。

## ファイル構成

```text
permission-guard.js              フック本体（このファイルだけで動きます）
examples/settings.json           フックの登録と deny ルールの例
examples/permission-guard.json   設定ファイルの例
test/classify.test.js            分類のテスト
test/e2e.test.js                 子プロセスで起動する E2E テスト
```

## 開発について

Claude Code を使って開発し、設計の判断・テスト・レビューは自分で行っています。

個人のプロジェクトで、Anthropic とは関係ありません。

## ライセンス

MIT License。詳しくは [LICENSE](LICENSE) を見てください。

## English summary

A PreToolUse hook for Claude Code that reads each Bash command before it runs. Commands that need a human decision (recursive or wildcard deletes, destructive SQL written on the command line, sending data out, download-and-run, package installs and npx runs of packages the project does not have, force pushes and pushes to main/master, permission changes, cloud writes, disk and system operations, and shapes that cannot be inspected) are sent to the permission prompt with a plain-language explanation of what the command does, the risk, the target, and when to allow or stop it. Harmless commands produce no output, so the normal permission flow is unchanged. It never returns `allow` or `deny`; keep hard blocks in `permissions.deny`. It is a single Node.js file with no dependencies, supports Japanese and English messages, and has an optional JSON config and decision log. It is string analysis, not a sandbox or a security boundary, and targets Bash on macOS and Linux (not PowerShell). This is a personal project and is not affiliated with Anthropic.
