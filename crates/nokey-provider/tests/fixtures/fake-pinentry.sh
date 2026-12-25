#!/bin/sh
# Stands in for pinentry in tests. FAKE_PINENTRY picks what GETPIN answers.
echo "OK Pleased to meet you"
desc=
while read -r cmd arg; do
  case "$cmd" in
    SETDESC) desc=$arg; echo OK ;;
    GETPIN)
      case "$FAKE_PINENTRY" in
        approve) echo "S PASSPHRASE_FROM_CACHE"; echo "D 12%2534 5"; echo OK ;;
        empty) echo OK ;;
        cancel) echo "ERR 83886179 Operation cancelled <Pinentry>" ;;
        no-tty) echo "ERR 83918950 Inappropriate ioctl for device <Pinentry>" ;;
        hang) exec /bin/sleep 30 ;;
        exit) exit 1 ;;
        long) printf '%01100d\n' 0 ;;
        echo-desc) echo "D $desc"; echo OK ;;
        echo-env) echo "D ${CARGO_MANIFEST_DIR-unset}"; echo OK ;;
      esac ;;
    *) echo OK ;;
  esac
done
