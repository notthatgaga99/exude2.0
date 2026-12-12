def search(request):
    q = request.args.get("q")
    return q
