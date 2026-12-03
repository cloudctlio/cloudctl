# Job worker: SQS job -> work -> result row in DynamoDB -> delete the message.
# Runs in the AWS CLI v2 image under bash. Messages are "<job_id> <size>".
set -u
echo "worker starting: queue=${QUEUE_URL} table=${TABLE_NAME} config=${CONFIG_PARAM}"
PAD=$(head -c 9000 /dev/zero | tr '\0' 'x')

load_config() {
  if ! MULT=$(aws ssm get-parameter --name "$CONFIG_PARAM" --query Parameter.Value --output text 2>&1); then
    echo "ERROR could not read config ${CONFIG_PARAM}: ${MULT}" >&2
    return 1
  fi
  CONFIG_AT=$(date +%s)
}

load_config || exit 1
while true; do
  if [ $(( $(date +%s) - CONFIG_AT )) -gt 60 ]; then load_config || exit 1; fi
  if ! out=$(aws sqs receive-message --queue-url "$QUEUE_URL" --max-number-of-messages 1 \
        --wait-time-seconds 10 --query 'Messages[0].[ReceiptHandle,Body]' --output text 2>&1); then
    echo "ERROR could not receive from the jobs queue: ${out}" >&2
    sleep 2
    continue
  fi
  if [ -z "$out" ] || [ "$out" = "None" ]; then continue; fi
  handle=$(printf '%s' "$out" | cut -f1)
  body=$(printf '%s' "$out" | cut -f2)
  job_id=${body%% *}
  size=${body##* }
  sleep "$size"
  result=$(( size * MULT ))
  item="{\"job_id\":{\"S\":\"${job_id}\"},\"status\":{\"S\":\"DONE\"},\"result\":{\"N\":\"${result}\"},\"done_at\":{\"N\":\"$(date +%s)\"},\"detail\":{\"S\":\"${PAD}\"}}"
  if ! err=$(aws dynamodb put-item --table-name "$TABLE_NAME" --item "$item" 2>&1); then
    echo "ERROR job ${job_id}: could not save the result: ${err}" >&2
    continue
  fi
  if ! err=$(aws sqs delete-message --queue-url "$QUEUE_URL" --receipt-handle "$handle" 2>&1); then
    echo "ERROR job ${job_id}: could not delete the message: ${err}" >&2
    continue
  fi
  echo "processed job ${job_id} size=${size} result=${result}"
done
