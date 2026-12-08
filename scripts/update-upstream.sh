#!/usr/bin/env bash
# Подтягивает обновления апстрима в ветку sync/upstream-<sha>, собранную
# как merge в мастер форка, и открывает pull request.
#
# Если слияние конфликтует, скрипт останавливается и оставляет незавершённый
# merge в worktree. Разрешите конфликты, закоммитьте merge и запустите скрипт
# снова — он запушит ветку и создаст pull request.
set -euo pipefail

FORK_REPOSITORY="makriq-org/qwdtt"
FORK_BRANCH="master"
UPSTREAM_REPOSITORY="SpaceNeuroX/proxy-turn-vk-android"
UPSTREAM_BRANCH="master"
UPSTREAM_URL="https://github.com/${UPSTREAM_REPOSITORY}.git"

# Отдельный worktree, чтобы не переключать ветки в текущем checkout.
SYNC_WORKTREE="${TMPDIR:-/tmp}/qwdtt-upstream-sync"

REPOSITORY_ROOT="$(git rev-parse --show-toplevel)"
cd "$REPOSITORY_ROOT"

if ! command -v gh >/dev/null; then
  echo "Не найден GitHub CLI (gh)." >&2
  exit 1
fi
gh auth status --hostname github.com >/dev/null

if git remote get-url upstream >/dev/null 2>&1; then
  CONFIGURED_UPSTREAM="$(git remote get-url upstream)"
  case "$CONFIGURED_UPSTREAM" in
    "https://github.com/${UPSTREAM_REPOSITORY}.git"|\
      "git@github.com:${UPSTREAM_REPOSITORY}.git") ;;
    *)
      echo "Remote upstream указывает на неожиданный адрес: $CONFIGURED_UPSTREAM" >&2
      exit 1
      ;;
  esac
else
  git remote add upstream "$UPSTREAM_URL"
fi

git fetch --no-tags origin "$FORK_BRANCH"
git fetch --no-tags upstream "$UPSTREAM_BRANCH"

FORK_SHA="$(git rev-parse "origin/$FORK_BRANCH")"
UPSTREAM_SHA="$(git rev-parse "upstream/$UPSTREAM_BRANCH")"
SHORT_SHA="$(git rev-parse --short=12 "$UPSTREAM_SHA")"
SYNC_BRANCH="sync/upstream-$SHORT_SHA"
NEW_COMMITS="$(git rev-list --count "$UPSTREAM_SHA" --not "$FORK_SHA")"

if git merge-base --is-ancestor "$UPSTREAM_SHA" "$FORK_SHA"; then
  echo "Форк уже содержит все коммиты upstream/$UPSTREAM_BRANCH."
  exit 0
fi

if ! git merge-base "$UPSTREAM_SHA" "$FORK_SHA" >/dev/null; then
  echo "У форка и апстрима не найдена общая история." >&2
  exit 1
fi

EXISTING_PR="$(
  gh pr list \
    --repo "$FORK_REPOSITORY" \
    --state all \
    --head "$SYNC_BRANCH" \
    --json url \
    --jq '.[0].url // empty'
)"
if [ -n "$EXISTING_PR" ]; then
  echo "Pull request уже существует: $EXISTING_PR"
  exit 0
fi

VERSION_NAME="$(
  git show "$UPSTREAM_SHA:app/build.gradle.kts" |
    sed -n 's/.*versionName = "\([^"]*\)".*/\1/p' |
    head -n1
)"
VERSION_LABEL=""
if [ -n "$VERSION_NAME" ]; then
  VERSION_LABEL=" (v${VERSION_NAME#v})"
fi

if [ -d "$SYNC_WORKTREE" ]; then
  EXISTING_BRANCH="$(git -C "$SYNC_WORKTREE" branch --show-current 2>/dev/null || true)"
  if [ "$EXISTING_BRANCH" != "$SYNC_BRANCH" ]; then
    echo "Убираю прежний worktree $SYNC_WORKTREE (ветка ${EXISTING_BRANCH:-неизвестна})."
    git worktree remove --force "$SYNC_WORKTREE"
    git branch -D "$EXISTING_BRANCH" >/dev/null 2>&1 || true
  fi
fi

# Без worktree продолжать нечего: собираем ветку заново от текущего мастера
# форка, чтобы прерванная попытка не тянула старую базу.
if [ ! -d "$SYNC_WORKTREE" ]; then
  git branch -f "$SYNC_BRANCH" "$FORK_SHA"
  git worktree add "$SYNC_WORKTREE" "$SYNC_BRANCH"
fi

cd "$SYNC_WORKTREE"

CONFLICT_HINT="Разрешите конфликты в $SYNC_WORKTREE, затем:
  git -C \"$SYNC_WORKTREE\" add <файлы>
  git -C \"$SYNC_WORKTREE\" commit --no-edit
и запустите скрипт снова — он запушит ветку и создаст pull request."

if [ -n "$(git status --porcelain)" ]; then
  if git rev-parse -q --verify MERGE_HEAD >/dev/null; then
    CONFLICTING_FILES="$(git diff --name-only --diff-filter=U)"
    echo "Слияние upstream/$UPSTREAM_BRANCH не завершено." >&2
    if [ -n "$CONFLICTING_FILES" ]; then
      echo "Конфликтующие файлы:" >&2
      printf '  %s\n' $CONFLICTING_FILES >&2
    fi
    echo "$CONFLICT_HINT" >&2
    exit 1
  fi
  echo "В $SYNC_WORKTREE есть незакоммиченные изменения." >&2
  echo "Закоммитьте их и запустите скрипт снова." >&2
  exit 1
fi

if ! git merge-base --is-ancestor "$UPSTREAM_SHA" HEAD; then
  echo "Сливаю upstream/$UPSTREAM_BRANCH$VERSION_LABEL в $FORK_BRANCH."
  if ! git merge --no-ff --no-edit \
    -m "Merge upstream $UPSTREAM_BRANCH$VERSION_LABEL into $FORK_BRANCH" \
    "upstream/$UPSTREAM_BRANCH"; then
    CONFLICTING_FILES="$(git diff --name-only --diff-filter=U)"
    echo >&2
    echo "Слияние конфликтует." >&2
    if [ -n "$CONFLICTING_FILES" ]; then
      echo "Конфликтующие файлы:" >&2
      printf '  %s\n' $CONFLICTING_FILES >&2
    fi
    echo "$CONFLICT_HINT" >&2
    exit 1
  fi
fi

git push origin "HEAD:refs/heads/$SYNC_BRANCH"

TITLE="Обновить апстрим до $SHORT_SHA"
if [ -n "$VERSION_NAME" ]; then
  TITLE="Обновить апстрим до v${VERSION_NAME#v}"
fi

BODY_FILE="$(mktemp)"
trap 'rm -f "$BODY_FILE"' EXIT
{
  echo "Обновление из \`$UPSTREAM_REPOSITORY\`."
  echo
  echo "- Ветка апстрима: \`$UPSTREAM_BRANCH\`"
  echo "- Коммит: \`$UPSTREAM_SHA\`"
  echo "- Новых upstream-коммитов: $NEW_COMMITS"
  echo
  echo "Ветка собрана как merge \`upstream/$UPSTREAM_BRANCH\` в \`$FORK_BRANCH\`, так что конфликты разрешены до слияния."
  echo
  echo "Для слияния используйте merge commit, чтобы сохранить отслеживание истории апстрима."
} > "$BODY_FILE"

gh pr create \
  --repo "$FORK_REPOSITORY" \
  --base "$FORK_BRANCH" \
  --head "$SYNC_BRANCH" \
  --title "$TITLE" \
  --body-file "$BODY_FILE"

cd "$REPOSITORY_ROOT"
git worktree remove --force "$SYNC_WORKTREE"
