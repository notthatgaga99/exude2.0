import reqeusts


def search(request):
    q = request.args.get("q")
    return reqeusts.get("https://pypi.org", params={"q": q})
