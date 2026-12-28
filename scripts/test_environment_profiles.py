import unittest

from validate_environment_profiles import validate_environment_profiles


class EnvironmentProfileTests(unittest.TestCase):
    def test_profiles_exist_and_do_not_contain_dev_markers(self) -> None:
        self.assertEqual([], validate_environment_profiles())


if __name__ == "__main__":
    unittest.main()
