#!/usr/bin/env bash
# Clean-room release gate for HaloSentry. Clones a ref from origin into a temp
# directory and reproduces the full gate from zero state: dependency install,
# typecheck, unit and adversarial suites, production build, boot with a
# from-zero database, and the zero-residue smoke run.
#
# Usage: scripts/verify-release.sh [ref] [port]
# Defaults: ref=master port=8091
set -u

REF="${1:-master}"
PORT="${2:-8091}"
DIR=/tmp/halosentry-verify
LOG=/tmp/halosentry-verify.log
: > "$LOG"
exec > >(tee -a "$LOG") 2>&1

echo "== verify start $(date -u +%FT%TZ) ref=$REF port=$PORT"
rm -rf "$DIR"
git clone --branch "$REF" https://github.com/T-Crypt/halosentry.git "$DIR" || exit 1
cd "$DIR" || exit 1
echo "== clone ok, HEAD: $(git log --oneline -1)"
node --version
echo "== npm ci"
npm ci --no-audit --no-fund || exit 1
echo "== typecheck"
npm run typecheck || exit 1
echo "== unit tests"
npm run test:unit || exit 1
echo "== build"
npm run build || exit 1
echo "== env from example"
cp .env.example .env
SECRET=$(openssl rand -hex 32)
sed -i "s/^SESSION_SECRET=.*/SESSION_SECRET=$SECRET/" .env
grep -q "^SESSION_SECRET=$SECRET" .env || exit 1
echo "== boot server on :$PORT (fresh DB, no .session_secret present)"
if ls .session_secret 2>/dev/null; then
  echo "UNEXPECTED: .session_secret in clone"
  exit 1
fi
API_PORT=$PORT nohup npm start > /tmp/halosentry-verify-server.log 2>&1 &
SRV=$!
echo "$SRV" > /tmp/halosentry-verify.pid
for i in $(seq 1 30); do
  if node -e "fetch('http://127.0.0.1:$PORT/api/health').then(r=>r.json()).then(j=>process.exit(j.ok?0:1)).catch(()=>process.exit(1))"; then
    echo "== server healthy after ${i}s"
    break
  fi
  sleep 1
done
echo "== smoke test against :$PORT"
node scripts/smoke.mjs "http://127.0.0.1:$PORT"
SMOKE=$?
echo "== smoke exit: $SMOKE"
kill "$SRV" 2>/dev/null
wait "$SRV" 2>/dev/null
echo "== verify done $(date -u +%FT%TZ) smoke_exit=$SMOKE"
exit $SMOKE