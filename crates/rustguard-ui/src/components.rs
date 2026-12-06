use crate::theme::RustGuardTheme;
use iced::widget::canvas::{self, Frame, Geometry, Path, Stroke};
use iced::widget::{button, container, text, Canvas};
use iced::{Border, Color, Element, Length, Point, Rectangle, Renderer, Shadow, Theme, Vector};

/// Styled translucent bento card matching Apple + Fluent 2 design tokens.
pub fn bento_card<'a, M: 'a>(
    theme: &RustGuardTheme,
    content: impl Into<Element<'a, M>>,
) -> Element<'a, M> {
    let bg = theme.surface_card;
    let border = theme.border_hairline;
    container(content)
        .padding(16)
        .style(move |_| container::Style {
            background: Some(bg.into()),
            border: Border {
                color: border,
                width: 1.0,
                radius: 14.0.into(),
            },
            shadow: Shadow {
                color: Color::from_rgba8(0, 0, 0, 0.22),
                offset: Vector::new(0.0, 6.0),
                blur_radius: 18.0,
            },
            text_color: None,
        })
        .into()
}

/// Pill action button with subtle semantic styling.
pub fn pill_button<'a, M: Clone + 'a>(
    label: impl Into<String>,
    accent: Color,
    on_press: M,
) -> Element<'a, M> {
    button(text(label.into()).size(13))
        .padding([7, 14])
        .on_press(on_press)
        .style(move |_, status| {
            let alpha = match status {
                button::Status::Hovered => 0.28,
                button::Status::Pressed => 0.36,
                _ => 0.18,
            };
            button::Style {
                background: Some(Color { a: alpha, ..accent }.into()),
                text_color: accent,
                border: Border {
                    color: Color { a: 0.38, ..accent },
                    width: 1.0,
                    radius: 999.0.into(),
                },
                shadow: Shadow::default(),
            }
        })
        .into()
}

/// Hero animated Protection Orb (`Canvas`) with glowing concentric rings.
pub struct ProtectionOrbProgram {
    /// Animated active intensity (`0.0..=1.0`).
    pub active_progress: f32,
    /// Accent color.
    pub color: Color,
}

impl<M> canvas::Program<M> for ProtectionOrbProgram {
    type State = ();

    fn draw(
        &self,
        _state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: iced::mouse::Cursor,
    ) -> Vec<Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        let center = Point::new(bounds.width / 2.0, bounds.height / 2.0);
        let base_r = bounds.width.min(bounds.height) * 0.32;

        for (ring, mult, alpha) in [(3, 1.48, 0.08), (2, 1.24, 0.16), (1, 1.0, 0.28)] {
            let _ = ring;
            let r = base_r * (0.88 + 0.12 * self.active_progress) * mult;
            let circle = Path::circle(center, r);
            frame.fill(
                &circle,
                Color {
                    a: alpha,
                    ..self.color
                },
            );
        }

        let core = Path::circle(center, base_r * 0.72);
        frame.fill(&core, self.color);
        vec![frame.into_geometry()]
    }
}

/// Build the Protection Orb widget.
pub fn protection_orb<'a, M: 'a>(active_progress: f32, color: Color) -> Element<'a, M> {
    Canvas::new(ProtectionOrbProgram {
        active_progress,
        color,
    })
    .width(Length::Fixed(84.0))
    .height(Length::Fixed(84.0))
    .into()
}

/// Smooth sparkline chart widget rendered on `wgpu` Canvas.
pub struct SparklineProgram {
    /// Sample points.
    pub points: Vec<f32>,
    /// Stroke color.
    pub color: Color,
}

impl<M> canvas::Program<M> for SparklineProgram {
    type State = ();

    fn draw(
        &self,
        _state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: iced::mouse::Cursor,
    ) -> Vec<Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        if self.points.len() < 2 {
            return vec![frame.into_geometry()];
        }
        let max_v = self.points.iter().copied().fold(1.0f32, f32::max).max(1.0);
        let step_x = bounds.width / (self.points.len() - 1) as f32;

        let path = Path::new(|b| {
            for (i, &val) in self.points.iter().enumerate() {
                let x = i as f32 * step_x;
                let y = bounds.height - (val / max_v) * (bounds.height - 6.0) - 3.0;
                if i == 0 {
                    b.move_to(Point::new(x, y));
                } else {
                    b.line_to(Point::new(x, y));
                }
            }
        });

        frame.stroke(
            &path,
            Stroke::default().with_color(self.color).with_width(2.2),
        );
        vec![frame.into_geometry()]
    }
}

/// Render a sparkline canvas widget.
pub fn sparkline<'a, M: 'a>(points: Vec<f32>, color: Color) -> Element<'a, M> {
    Canvas::new(SparklineProgram { points, color })
        .width(Length::Fill)
        .height(Length::Fixed(42.0))
        .into()
}
