from forensic_platform.core.config import ForensicConfig
from forensic_platform.core.state import JobState

def test_job_state_checkpointing(tmp_path):
    config = ForensicConfig(output_root=str(tmp_path))
    state = JobState(config)
    
    assert state.is_completed("hash") is False
    state.save_checkpoint("hash")
    assert state.is_completed("hash") is True
    
    # Verify persistence
    state2 = JobState(config, existing_state_path=str(state.state_file))
    assert state2.is_completed("hash") is True
