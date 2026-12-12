def get_record(request, current_user):
    record_id = request.args.get("id")
    record = Record.query.get(record_id)
    if record.owner_id != current_user.id:
        raise PermissionError("owner mismatch")
    return record
