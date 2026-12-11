# 构建并打包插件。
#
# just run                              # -> ../local-dsh-desensitize
# just run local-dsh-desensitize_tmp    # -> ../local-dsh-desensitize_tmp
# just run /tmp/dsh-pack                # 绝对路径也可
#
# just upgrade                          # 构建、打包、安装并自动重启 Desktop
[doc('构建并打包插件：just run [folder]')]
run folder="local-dsh-desensitize":
    #!/usr/bin/env bash
    set -euo pipefail
    dir={{ quote(folder) }}
    if [[ -z "$dir" ]]; then
        echo 'error: destination folder must not be empty' >&2
        exit 2
    fi
    case "$dir" in
        /*) target="$dir" ;;
        *) target="../$dir" ;;
    esac
    if [[ -e "$target" && ! -d "$target" ]]; then
        echo "error: $target exists but is not a directory" >&2
        exit 2
    fi
    mkdir -p "$target"
    npm run build
    npm pack --pack-destination "$target"
    echo "packed into $target"

# 构建、打包并安装到 DSH profile；desktop 会先退出、安装后重新打开 Desktop。
#
# just upgrade                         # 安装到 desktop，并自动重启 Desktop
# just upgrade web                     # 安装到 web profile（不重启 Desktop）
# just upgrade desktop /tmp/dsh-pack   # 自定义打包目录
# just upgrade desktop local-dsh-desensitize false   # 只安装，不退出/重启
[doc('构建、打包并安装到 DSH profile（desktop 自动重启）：just upgrade [profile] [folder] [restart]')]
upgrade profile="desktop" folder="local-dsh-desensitize" restart="true": (run folder)
    #!/usr/bin/env bash
    set -euo pipefail
    folder={{ quote(folder) }}
    profile={{ quote(profile) }}
    restart={{ quote(restart) }}

    if [[ -z "$profile" ]]; then
        echo 'error: profile must not be empty' >&2
        exit 2
    fi
    case "$restart" in
        true|false) ;;
        *)
            echo 'error: restart must be true or false' >&2
            exit 2
            ;;
    esac

    case "$folder" in
        /*) target="$folder" ;;
        *) target="../$folder" ;;
    esac
    version=$(node -p "JSON.parse(require('node:fs').readFileSync('package.json', 'utf8')).version")
    tarball="$target/local-dsh-desensitize-$version.tgz"
    if [[ ! -f "$tarball" ]]; then
        echo "error: tarball not found: $tarball" >&2
        exit 2
    fi
    tarball=$(cd "$(dirname "$tarball")" && pwd)/$(basename "$tarball")

    resolve_dsh() {
        if [[ -n "${DSH_CLI:-}" ]]; then
            printf '%s\n' "$DSH_CLI"
            return 0
        fi
        if [[ -n "${DSH_NODE_EXECUTABLE:-}" ]]; then
            local shim="$(dirname "$(dirname "$DSH_NODE_EXECUTABLE")")/Resources/runtime/cli/bin/dsh"
            if [[ -x "$shim" ]]; then
                printf '%s\n' "$shim"
                return 0
            fi
        fi
        if command -v dsh >/dev/null 2>&1; then
            command -v dsh
            return 0
        fi
        local bundled="/Applications/DeepSeek Harness.app/Contents/Resources/runtime/cli/bin/dsh"
        if [[ -x "$bundled" ]]; then
            printf '%s\n' "$bundled"
            return 0
        fi
        return 1
    }

    resolve_app() {
        if [[ -n "${DSH_APP_PATH:-}" && -d "${DSH_APP_PATH:-}" ]]; then
            printf '%s\n' "$DSH_APP_PATH"
            return 0
        fi
        if [[ -n "${DSH_NODE_EXECUTABLE:-}" ]]; then
            local candidate
            candidate="$(cd "$(dirname "$DSH_NODE_EXECUTABLE")/../.." 2>/dev/null && pwd)" || candidate=""
            if [[ "$candidate" == *.app && -d "$candidate" ]]; then
                printf '%s\n' "$candidate"
                return 0
            fi
        fi
        local bundled="/Applications/DeepSeek Harness.app"
        if [[ -d "$bundled" ]]; then
            printf '%s\n' "$bundled"
            return 0
        fi
        return 1
    }

    if ! dsh_cli=$(resolve_dsh); then
        echo 'error: dsh CLI not found; put dsh on PATH, or set DSH_CLI=/path/to/dsh' >&2
        exit 2
    fi

    app_path=""
    app_id="com.deepseek.dsh"
    reopen_armed=false

    desktop_running() {
        [[ "$(osascript -e "application id \"$app_id\" is running" 2>/dev/null || true)" == true ]]
    }

    reopen_desktop() {
        if [[ "$reopen_armed" == true && -d "$app_path" ]]; then
            echo 'opening DSH Desktop...'
            if ! open "$app_path"; then
                echo 'warning: could not reopen DSH Desktop; open it manually' >&2
            fi
        fi
    }
    trap reopen_desktop EXIT

    if [[ "$restart" == true && "$profile" == desktop ]]; then
        if [[ -n "${DSH_PROFILE_DIR:-}${DSH_SESSION_ID:-}" ]]; then
            echo 'error: this shell is launched by DSH; quitting Desktop would terminate this command.' >&2
            echo 'error: run just upgrade from a normal terminal, or pass false as the restart argument.' >&2
            exit 2
        fi
        if ! app_path=$(resolve_app); then
            echo 'warning: DSH Desktop app not found; installing without automatic restart' >&2
        else
            if desktop_running; then
                echo 'quitting DSH Desktop...'
                osascript -e "tell application id \"$app_id\" to quit" >/dev/null 2>&1 || true
                for _ in {1..60}; do
                    desktop_running || break
                    sleep 0.5
                done
                if desktop_running; then
                    echo 'error: DSH Desktop did not quit within 30s; quit it manually and re-run' >&2
                    exit 2
                fi
            fi
            reopen_armed=true
        fi
    elif [[ "$restart" == true ]]; then
        echo "note: profile '$profile' is not the desktop profile; skipping automatic restart" >&2
    fi

    dsh_home="${DSH_HOME:-$HOME/.dsh}"
    profile_manifest="$dsh_home/profiles/$profile/package.json"
    previous_installed=false
    if [[ -f "$profile_manifest" ]] && node -e 'const fs = require("node:fs"); const m = JSON.parse(fs.readFileSync(process.argv[1], "utf8")); process.exit(m.dependencies && m.dependencies["@local/dsh-desensitize"] ? 0 : 1)' "$profile_manifest" 2>/dev/null; then
        previous_installed=true
    fi

    echo "using $dsh_cli (profile: $profile)"
    if [[ "$previous_installed" == true ]]; then
        if ! "$dsh_cli" plugin --profile "$profile" remove @local/dsh-desensitize; then
            echo 'warning: could not remove the previous version; continuing with add' >&2
        fi
    fi
    "$dsh_cli" plugin --profile "$profile" add "$tarball"
    echo "installed $tarball into profile $profile"
    if [[ "$reopen_armed" != true ]]; then
        echo 'restart the relevant DSH process to load the new version'
    fi
