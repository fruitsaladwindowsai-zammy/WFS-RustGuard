use std::time::Instant;

/// Spring preset parameters `(stiffness, damping)`.
#[derive(Debug, Clone, Copy)]
pub struct SpringPreset {
    /// Spring stiffness `k`.
    pub stiffness: f32,
    /// Damping factor `c`.
    pub damping: f32,
}

/// Snappy spring for toggle switches, pills, and hover states.
pub const SPRING_SNAPPY: SpringPreset = SpringPreset {
    stiffness: 420.0,
    damping: 32.0,
};
/// Smooth spring for sidebar capsule, inspector drawer, and modals.
pub const SPRING_SMOOTH: SpringPreset = SpringPreset {
    stiffness: 260.0,
    damping: 28.0,
};
/// Gentle spring for orb pulse, charts, and counters.
pub const SPRING_GENTLE: SpringPreset = SpringPreset {
    stiffness: 160.0,
    damping: 24.0,
};

/// Critically-damped spring scalar animated at monitor refresh rate (`60–144 Hz`).
#[derive(Debug, Clone, Copy)]
pub struct SpringValue {
    /// Current animated value.
    pub value: f32,
    /// Target resting value.
    pub target: f32,
    /// Current velocity.
    pub velocity: f32,
    /// Preset dynamics.
    pub preset: SpringPreset,
}

impl SpringValue {
    /// Create a settled spring at `initial`.
    pub fn new(initial: f32, preset: SpringPreset) -> Self {
        Self {
            value: initial,
            target: initial,
            velocity: 0.0,
            preset,
        }
    }

    /// Set a new target value.
    pub fn set_target(&mut self, target: f32) {
        self.target = target;
    }

    /// Snap immediately (e.g. when Reduced Motion is enabled).
    pub fn snap(&mut self, target: f32) {
        self.target = target;
        self.value = target;
        self.velocity = 0.0;
    }

    /// True if still moving toward `target`.
    pub fn is_active(&self) -> bool {
        (self.value - self.target).abs() > 0.001 || self.velocity.abs() > 0.001
    }

    /// Step physics simulation by `dt` seconds (clamped to <= 1/30s).
    pub fn step(&mut self, dt: f32, reduced_motion: bool) {
        if reduced_motion {
            self.snap(self.target);
            return;
        }
        if !self.is_active() {
            self.value = self.target;
            self.velocity = 0.0;
            return;
        }
        let dt = dt.min(1.0 / 30.0);
        let force = -self.preset.stiffness * (self.value - self.target);
        let damping = -self.preset.damping * self.velocity;
        self.velocity += (force + damping) * dt;
        self.value += self.velocity * dt;

        if !self.is_active() {
            self.value = self.target;
            self.velocity = 0.0;
        }
    }
}

/// Coordinates all UI springs so `iced::window::frames()` runs ONLY when animations are active (0% idle CPU/GPU).
#[derive(Debug, Clone)]
pub struct AnimationCoordinator {
    /// Sidebar active pill Y-index (`0.0..=8.0`).
    pub sidebar_index: SpringValue,
    /// Right inspector drawer openness (`0.0` closed .. `1.0` open).
    pub drawer_open: SpringValue,
    /// Protection orb scale/intensity (`0.0` paused .. `1.0` active).
    pub orb_active: SpringValue,
    /// Command palette (`Ctrl+K`) openness (`0.0` .. `1.0`).
    pub palette_open: SpringValue,
    /// Last frame timestamp.
    pub last_tick: Instant,
    /// Reduced motion accessibility flag.
    pub reduced_motion: bool,
}

impl Default for AnimationCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl AnimationCoordinator {
    /// Create coordinator in settled initial state.
    pub fn new() -> Self {
        Self {
            sidebar_index: SpringValue::new(0.0, SPRING_SMOOTH),
            drawer_open: SpringValue::new(0.0, SPRING_SMOOTH),
            orb_active: SpringValue::new(1.0, SPRING_GENTLE),
            palette_open: SpringValue::new(0.0, SPRING_SNAPPY),
            last_tick: Instant::now(),
            reduced_motion: false,
        }
    }

    /// True if any spring is currently animating (controls `iced::window::frames()` subscription).
    pub fn any_active(&self) -> bool {
        self.sidebar_index.is_active()
            || self.drawer_open.is_active()
            || self.orb_active.is_active()
            || self.palette_open.is_active()
    }

    /// Advance all springs to `now`.
    pub fn tick(&mut self, now: Instant) {
        let dt = now
            .saturating_duration_since(self.last_tick)
            .as_secs_f32()
            .max(0.001);
        self.last_tick = now;
        self.sidebar_index.step(dt, self.reduced_motion);
        self.drawer_open.step(dt, self.reduced_motion);
        self.orb_active.step(dt, self.reduced_motion);
        self.palette_open.step(dt, self.reduced_motion);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_spring_converges_and_settles_to_idle() {
        let mut s = SpringValue::new(0.0, SPRING_SNAPPY);
        s.set_target(1.0);
        assert!(s.is_active());
        for _ in 0..240 {
            s.step(1.0 / 60.0, false);
        }
        assert!(!s.is_active());
        assert!((s.value - 1.0).abs() < 0.01);
    }
}
