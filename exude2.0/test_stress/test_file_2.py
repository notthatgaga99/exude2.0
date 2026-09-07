
def function_2(param):
    query = f"SELECT * FROM table WHERE id = {param}"
    return db.execute(query)

class Class_2:
    def method_2(self):
        secret = "hardcoded-secret-2"
        return secret
