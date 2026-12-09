CREATE TABLE orders (id BIGSERIAL PRIMARY KEY, user_id INT NOT NULL REFERENCES users(id), total NUMERIC(10,2), created_at TIMESTAMPTZ DEFAULT now());
CREATE INDEX idx_orders_user ON orders (user_id);
