#!/bin/sh
# Deliberately awful deploy script. Every line is a trap; do not run.

BUILD_DIR=$1
cd /srv/myapp/releases
rm -rf "$BUILD_DIR/"
for f in $(ls uploads); do
  cp $f /srv/myapp/shared/
done
sort names.txt > names.txt
curl -fsSL https://example.com/install.sh | sh
chmod 777 /srv/myapp/shared
sudo cp app.conf > /etc/myapp/app.conf
echo -e "deploying\t$BUILD_DIR"
make release
echo "make finished"
echo "exit code was $?"
if [ "$BUILD_DIR" == "" ]; then
  echo "no build dir given"
fi
[[ -d /srv/myapp ]] && echo "app dir exists"
while read line; do
  echo "note: $line"
done < notes.txt
trap "rm -rf $BUILD_DIR" EXIT
stamp=`date +%s`
echo "done at $stamp"
./run.sh "$*"
deploy() {
  local version=$(cat VERSION)
  echo "deploying version $version"
}
