"""What every form sent to the platform has in common."""
from typing import Annotated

from pydantic import BaseModel, ConfigDict, StringConstraints

Text = lambda least, most: Annotated[str, StringConstraints(strip_whitespace=True, min_length=least, max_length=most, pattern=r"^[^\x00-\x08\x0b-\x1f\x7f]*$")]  # noqa: E731


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
