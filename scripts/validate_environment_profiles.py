from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
SERVICES = ("authservice", "gateway", "orderservice")
PROFILES = ("dev", "uat", "prod")
FORBIDDEN_PROD_TEST_MARKERS = (
    "private-ca",
    "test-ca",
    "android-test-client",
    "spiffe://local/",
    "10.0.2.2",
)


def validate_environment_profiles() -> list[str]:
    errors: list[str] = []
    for service in SERVICES:
        resources = ROOT / service / "src/main/resources"
        if not (resources / "application.yaml").is_file():
            errors.append(f"{service}: missing shared application.yaml")
        for profile in PROFILES:
            path = resources / f"application-{profile}.yaml"
            if not path.is_file():
                errors.append(f"{service}: missing application-{profile}.yaml")
        for profile in ("uat", "prod"):
            path = resources / f"application-{profile}.yaml"
            if not path.is_file():
                continue
            content = path.read_text().lower()
            for marker in FORBIDDEN_PROD_TEST_MARKERS:
                if marker in content:
                    errors.append(f"{path}: contains development marker {marker}")
    return errors


def main() -> int:
    errors = validate_environment_profiles()
    if errors:
        print("\n".join(errors))
        return 1
    print("Environment profile validation passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
