# inject_and_log.sh
START_TIME=$(date '+%s.%N')
cansend vcan0 123#11223344AABBCCDD
echo "Injected at $START_TIME" >> injection.log