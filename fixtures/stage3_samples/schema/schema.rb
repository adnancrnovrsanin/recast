ActiveRecord::Schema.define(version: 2024_01_01_000000) do
  create_table "orders", force: :cascade do |t|
    t.integer "user_id", null: false
    t.decimal "total"
    t.datetime "created_at", null: false
    t.index ["user_id"], name: "index_orders_on_user_id"
  end

  add_foreign_key "orders", "users"
end
