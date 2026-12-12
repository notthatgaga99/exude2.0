def search(request):
    q = request.args.get("q")
    return run_query(q)


def run_query(q):
    cursor.execute("SELECT * FROM items WHERE name = '" + q + "'")
