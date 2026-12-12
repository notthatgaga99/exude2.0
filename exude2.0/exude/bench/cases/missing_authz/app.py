def get_record(request):
    record_id = request.args.get("id")
    record = Record.query.get(record_id)
    return record
