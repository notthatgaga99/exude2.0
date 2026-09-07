
def function_1(param):
    query = f"SELECT * FROM table WHERE id = {param}"
    return db.execute(query)

class Class_1:
    def method_1(self):
        secret = "hardcoded-secret-1"
        return secret
