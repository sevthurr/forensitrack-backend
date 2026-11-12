
from getpass import getpass

from supabase import create_client
from src.core.config import settings


supabase = create_client(
    settings.supabase_url,
    settings.supabase_publishable_key
)

email = input("Administrator email: ").strip()
password = getpass("Administrator password: ")

try:
    response = supabase.auth.sign_in_with_password({
        "email": email,
        "password": password
    })

    if response.session:
        print("\nLogin successful!")
        print("User ID:", response.user.id)
        print("\nAccess token:")
        print(response.session.access_token)
    else:
        print("Login failed: No session returned.")

except Exception as error:
    print("Login failed!")
    print("Error type:", type(error).__name__)
    print("Check your credentials and Supabase Auth settings.")
